#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Konstantin Ryabitsev <konstantin@linuxfoundation.org>
#
# Validate a kremail list directory before pushing changes.
#
# Run from a list git checkout (or pass the path) to verify:
#   - list.yaml parses and every subscriber entry is well-formed
#   - every subscriber's referenced material is present and usable:
#       OpenPGP: matching cert in .pgpkeys/, address on the cert,
#                not expired, has a policy-valid encryption subkey
#       S/MIME:  matching .certs/<addr>.crt, address matches,
#                within validity window
#
# Designed for list admins to run on a workstation. Deliberately does
# NOT depend on the kremail package -- only standard pieces an admin
# is likely to already have installed:
#   - PyYAML            (`pip install PyYAML` or distro python3-yaml)
#   - pysequoia         (`pip install pysequoia`)
#   - cryptography      (`pip install cryptography`; only loaded when
#                       at least one subscriber uses S/MIME)
#
# Exits 0 when every enabled subscriber checks out, 1 otherwise.

import argparse
import datetime
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import yaml
from pysequoia import Cert, encrypt
from pysequoia import packet as pgp_packet

# Status tags chosen so the most common terminals align nicely without
# any padding logic: every tag is six characters wide.
TAG_OK = "[ OK ]"
TAG_WARN = "[WARN]"
TAG_FAIL = "[FAIL]"
TAG_SKIP = "[SKIP]"

# Plain ANSI escapes rather than a library like rich: admins shouldn't
# need another package, and only the fixed tags get coloured, so UIDs
# and exception text are never parsed as markup.
TAG_COLORS = {TAG_OK: "32", TAG_WARN: "33", TAG_FAIL: "31", TAG_SKIP: "35"}

# Name the tool outright: "rebind with a modern hash" alone sent keyholders
# to resign-modern-hash.py, which fixes their signatures on *other* keys
# and reports all-OK while their own key stays broken.
REBIND_HINT = "keyholder must run tools/rebind-modern-hash.py on their own key"

# Same regex kremail.mail uses for subscriber addresses; keep them in
# lockstep so this tool catches exactly what the daemon would refuse.
RE_EMAIL = re.compile(r"^\w+([\.-]?\w+)*@\w+([\.-]?\w+)*(\.\w{2,})+$")


class SchemaError(Exception):
    """Raised when list.yaml doesn't match the kremail subscriber schema."""


class Subscriber:
    """A single subscriber entry parsed from list.yaml.

    Mirrors kremail.config.account_config closely enough that the same
    fields and validation errors surface here. The kremail-side class
    pulls in the rest of the config plumbing (base config, secrets dir,
    daemon options) which we don't need for a dry-run check.
    """

    def __init__(self, addr, cfg):
        if not RE_EMAIL.match(addr):
            raise SchemaError("Invalid email address: %s" % addr)
        if cfg is None:
            cfg = {}

        name = cfg.get("name")
        if not name:
            raise SchemaError(
                "Missing config entry: list.yaml.subscribers.addr.name (%s)" % addr
            )

        self.addr = addr
        self.name = name
        self.enabled = bool(cfg.get("enabled", False))
        self.use_smime = bool(cfg.get("use_smime", False))
        self.use_transport = bool(cfg.get("use_transport", False))
        self.strict_uid = bool(cfg.get("strict_uid", True))

        if self.use_smime and self.use_transport:
            raise SchemaError(
                "use_smime and use_transport cannot both be set for %s" % addr
            )

        # Cast via str() because PyYAML parses all-digit fingerprints
        # as ints unless they're quoted in the file. Lowercase to match
        # pysequoia's Cert.fingerprint, which is the dict key we'll
        # look up against later.
        fpr = cfg.get("fingerprint")
        self.fingerprint = str(fpr).lower() if fpr is not None else None

        aliases = cfg.get("aliases") or []
        self.aliases = list(aliases)


def _classify(sub):
    """Return a short label for what kind of subscriber this is.

    Matches the precedence in kremail.maillist.check_keys: S/MIME wins
    over OpenPGP, and use_transport bypasses key checks entirely.
    """
    if not sub.enabled:
        return "disabled"
    if sub.use_transport:
        return "transport"
    if sub.use_smime:
        return "S/MIME"
    return "OpenPGP"


def _all_user_ids(cert):
    """Return every UID string physically present on the cert.

    cert.user_ids is filtered by sequoia's StandardPolicy: a UID whose
    only binding signature uses a hash sequoia rejects (notably SHA-1)
    is invisible at the high-level API even when the UID packet is
    right there in the cert. For a configuration sanity check the
    trust anchor is the configured fingerprint, not the UID binding,
    so reparse at the packet level to also see legacy UIDs.
    """
    try:
        pile = pgp_packet.PacketPile.from_bytes(bytes(cert))
    except Exception:
        return []
    return [
        p.user_id
        for p in pile
        if p.tag == pgp_packet.Tag.UserID and p.user_id is not None
    ]


def _policy_user_ids(cert):
    """Return the policy-valid UID strings on the cert.

    Like Cert.expiration, pysequoia's Cert.user_ids raises RuntimeError
    when the primary key has no binding signature that passes
    StandardPolicy at the current time (typically SHA-1 self-signatures
    on legacy GnuPG keys). For such certs there are no policy-valid
    UIDs, so return an empty list and let the packet-level fallback
    (_all_user_ids) handle them.
    """
    try:
        return [str(u) for u in cert.user_ids]
    except RuntimeError:
        return []


def _addr_in_cert(cert, addr):
    """Return ('strong', 'weak', 'none') for whether addr is on the cert.

    'strong' -- matched a UID with a policy-valid binding signature
    'weak'   -- only matched a UID whose binding signature sequoia
                rejected (typically SHA-1 self-signatures on legacy
                GnuPG keys); kremail itself accepts these for the
                config-time check, so we surface a [WARN], not [FAIL]
    'none'   -- not on the cert at all (admin probably pasted the
                wrong fingerprint)
    """
    maddr = ("<%s>" % addr).lower()
    addr_low = addr.lower()

    def _match(uid_str):
        u = uid_str.lower()
        return maddr in u if "<" in u else u == addr_low

    strong_uids = _policy_user_ids(cert)
    for u in strong_uids:
        if _match(u):
            return "strong"

    for u in _all_user_ids(cert):
        if u in strong_uids:
            continue
        if _match(u):
            return "weak"

    return "none"


def _cert_can_encrypt(cert):
    """Check that pysequoia.encrypt() can actually use this cert.

    StandardPolicy filters subkey binding signatures the same way it
    filters UID bindings, so a cert whose only encryption-capable
    subkey is bound with SHA-1 will silently fail at delivery time.
    Probe with an empty payload to surface that failure here, before
    a list admin pushes the change.

    Returns (ok: bool, reason: str). reason is empty on success.
    """
    try:
        encrypt(b"", recipients=[cert], armor=False)
    except RuntimeError as ex:
        if "No suitable encryption subkey" not in str(ex):
            # Something else went wrong; let the caller report it
            # with the exception text rather than swallowing it.
            return False, "encryption probe failed: %s" % ex
        return False, (
            "no encryption-capable subkey with a policy-valid binding "
            "signature (typically SHA-1); %s" % REBIND_HINT
        )
    return True, ""


def _load_pgp_certs(keydir):
    """Build {fingerprint: Cert} from every .asc under keydir.

    Mirrors kremail.openpgp._load_certs_from_dir: a single .asc may
    contain more than one armored block; if both a secret-bearing and
    public-only copy share a fingerprint the secret-bearing one wins
    (it's a strict superset of the public-only one).
    """
    certs: dict[str, Cert] = {}
    if not keydir.is_dir():
        return certs
    for path in sorted(keydir.iterdir()):
        if path.suffix != ".asc":
            continue
        try:
            for cert in Cert.split_file(str(path)):
                existing = certs.get(cert.fingerprint)
                if existing is not None and existing.has_secret_keys:
                    continue
                certs[cert.fingerprint] = cert
        except Exception:
            continue
    return certs


def _key_listing(gpg, fpr):
    """Return a human-readable key listing header for fpr.

    Uses --list-options no-show-uid-validity so the output matches the
    format used by kernel.org's pgpkeys.git (no trust-level brackets on
    uid lines).  Fingerprint lines are compacted to remove the internal
    spaces that GnuPG 2.2+ inserts, again matching that reference format.
    """
    cmd = [
        gpg,
        "--list-options",
        "no-show-uid-validity",
        "--list-keys",
        "--fingerprint",
        "--with-subkey-fingerprints",
        fpr,
    ]
    res = subprocess.run(  # noqa: S603 -- gpg path is shutil.which-validated
        cmd, capture_output=True, text=True, check=False
    )
    lines = []
    for line in res.stdout.splitlines():
        stripped = line.lstrip()
        if stripped and all(c in "0123456789ABCDEFabcdef " for c in stripped):
            indent = len(line) - len(stripped)
            lines.append(" " * indent + stripped.replace(" ", ""))
        else:
            lines.append(line)
    return "\n".join(lines).strip()


def _keyring_has_key(gpg, fpr):
    """Return True if fpr is present in the operator's gpg keyring."""
    res = subprocess.run(  # noqa: S603 -- gpg path is shutil.which-validated
        [gpg, "--list-keys", fpr],
        capture_output=True,
        check=False,
    )
    return res.returncode == 0 and bool(res.stdout.strip())


def _export_from_keyring(gpg, fpr):
    """Export <fpr> as minimal ASCII-armored from the operator's gpg keyring.

    Returns the armored bytes on success, or None if the key isn't on
    the keyring -- gpg returns rc 0 with empty stdout in that case
    and prints 'WARNING: nothing exported' to stderr, which we ignore.
    """
    res = subprocess.run(  # noqa: S603 -- gpg path is shutil.which-validated
        [gpg, "--export-options", "export-minimal", "--export", "--armor", fpr],
        capture_output=True,
        check=False,
    )
    return res.stdout if res.stdout.strip() else None


def _auto_update_from_keyring(subs, certs, keydir):
    """Refresh existing .pgpkeys/<fpr>.asc files from the local gpg keyring.

    For every OpenPGP subscriber whose fingerprint is already present in
    certs, fetch the current version from the local gpg keyring and
    overwrite the .asc file.  Useful when a subscriber renews their key,
    adds a subkey, or extends their expiration date.

    Returns {lower_fpr: (path, addr)} for everything actually written.
    """
    gpg = shutil.which("gpg")
    if gpg is None:
        print("note: gpg not in PATH; --update-from-keyring is a no-op")
        return {}

    updated = {}
    for addr in sorted(subs):
        sub = subs[addr]
        if _classify(sub) != "OpenPGP":
            continue
        if not sub.fingerprint or sub.fingerprint not in certs:
            continue
        armored = _export_from_keyring(gpg, sub.fingerprint)
        if armored is None:
            continue
        path = keydir / ("%s.asc" % sub.fingerprint.upper())
        header = _key_listing(gpg, sub.fingerprint)
        try:
            path.write_bytes(header.encode() + b"\n\n" + armored)
        except OSError as ex:
            print("note: could not write %s: %s" % (path, ex))
            continue
        try:
            cert = next(
                (
                    c
                    for c in Cert.split_file(str(path))
                    if c.fingerprint == sub.fingerprint
                ),
                None,
            )
        except Exception as ex:
            print("note: updated %s isn't loadable: %s" % (path, ex))
            continue
        if cert is None:
            print(
                "note: gpg --export %s didn't yield a cert with that "
                "fingerprint; not writing %s" % (sub.fingerprint, path)
            )
            continue
        certs[sub.fingerprint] = cert
        updated[sub.fingerprint] = (path, addr)
    return updated


def _auto_import_missing(subs, certs, keydir):
    """Backfill missing .pgpkeys/<fpr>.asc from the local gpg keyring.

    For every OpenPGP subscriber whose configured fingerprint has no
    matching cert in keydir, ask gpg to export it. On success, write
    the ASCII-armored key to keydir/<UPPER_FPR>.asc and add it to the
    in-memory certs dict so the per-subscriber check sees it.

    Returns {lower_fpr: (path, addr)} for everything actually written.
    Validates the export contains the expected fingerprint before
    keeping the file -- a misconfigured keyring shouldn't be able to
    plant a cert under the wrong fingerprint.
    """
    gpg = shutil.which("gpg")
    if gpg is None:
        print("note: gpg not in PATH; --import-from-keyring is a no-op")
        return {}

    imported = {}
    for addr in sorted(subs):
        sub = subs[addr]
        if _classify(sub) != "OpenPGP":
            continue
        if not sub.fingerprint or sub.fingerprint in certs:
            continue
        armored = _export_from_keyring(gpg, sub.fingerprint)
        if armored is None:
            continue
        keydir.mkdir(parents=True, exist_ok=True)
        path = keydir / ("%s.asc" % sub.fingerprint.upper())
        header = _key_listing(gpg, sub.fingerprint)
        try:
            path.write_bytes(header.encode() + b"\n\n" + armored)
        except OSError as ex:
            print("note: could not write %s: %s" % (path, ex))
            continue
        try:
            cert = next(
                (
                    c
                    for c in Cert.split_file(str(path))
                    if c.fingerprint == sub.fingerprint
                ),
                None,
            )
        except Exception as ex:
            print("note: exported %s isn't loadable: %s" % (path, ex))
            path.unlink(missing_ok=True)
            continue
        if cert is None:
            print(
                "note: gpg --export %s didn't yield a cert with that "
                "fingerprint; not writing %s" % (sub.fingerprint, path)
            )
            path.unlink(missing_ok=True)
            continue
        certs[sub.fingerprint] = cert
        imported[sub.fingerprint] = (path, sub.addr)
    return imported


def _check_openpgp(sub, certs):
    """Run the OpenPGP-side check for one subscriber.

    Returns (tag, detail).
    """
    if not sub.fingerprint:
        return TAG_FAIL, "OpenPGP: no fingerprint configured"

    cert = certs.get(sub.fingerprint)
    if cert is None:
        return TAG_FAIL, "OpenPGP: No public key found for %s" % sub.addr

    try:
        exp = cert.expiration
    except RuntimeError:
        # pysequoia raises instead of returning a date when the primary
        # key has no policy-valid binding signature at the current time
        # (typically SHA-1 self-signatures on legacy GnuPG keys), so the
        # expiration can't be evaluated under StandardPolicy. The trust
        # anchor here is the configured fingerprint; the UID and
        # encryption checks below surface the weak-binding problem with
        # an actionable message.
        exp = None
    if exp is not None:
        now = datetime.datetime.now(datetime.timezone.utc)
        if now >= exp:
            return TAG_FAIL, "OpenPGP: key %s expired %s" % (cert.fingerprint, exp)

    addrs_to_check = [sub.addr] + list(sub.aliases)
    weak_addrs = []
    for addr in addrs_to_check:
        match = _addr_in_cert(cert, addr)
        if match == "none":
            uids = " ".join(_policy_user_ids(cert) or _all_user_ids(cert)) or "(none)"
            return TAG_FAIL, "OpenPGP: %s not in OpenPGP key %s; uids: %s" % (
                addr,
                cert.fingerprint,
                uids,
            )
        if match == "weak":
            weak_addrs.append(addr)

    ok, reason = _cert_can_encrypt(cert)
    if not ok:
        return TAG_FAIL, "OpenPGP: %s" % reason

    if weak_addrs:
        return (
            TAG_WARN,
            "OpenPGP (UID matched only via weak binding signature for %s; %s)"
            % (", ".join(weak_addrs), REBIND_HINT),
        )
    return TAG_OK, "OpenPGP"


def _check_smime(sub, certdir):
    """Run the S/MIME check for one subscriber.

    Lazy-imports `cryptography` so admins who only run OpenPGP lists
    don't need it installed at all. Returns (tag, detail).
    """
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
    except ImportError:
        return TAG_FAIL, (
            "S/MIME: cryptography package not installed (pip install cryptography)"
        )

    crt_path = certdir / (sub.addr + ".crt")
    try:
        cert = x509.load_pem_x509_certificate(crt_path.read_bytes())
    except Exception as ex:
        return TAG_FAIL, "S/MIME: cert %s not loadable: %s" % (crt_path, ex)

    cert_email = None
    for attr in cert.subject:
        if attr.oid == NameOID.EMAIL_ADDRESS:
            cert_email = attr.value
            break
    if not cert_email or cert_email != sub.addr:
        subj = cert.subject.rfc4514_string()
        return TAG_FAIL, "S/MIME: cert %s not matching subscriber: %s" % (
            crt_path,
            subj,
        )

    now = datetime.datetime.now(datetime.timezone.utc)
    nbef = cert.not_valid_before_utc
    naft = cert.not_valid_after_utc
    if now < nbef:
        return TAG_FAIL, "S/MIME: cert %s not yet valid: %s" % (crt_path, nbef)
    if now >= naft:
        return TAG_FAIL, "S/MIME: cert %s expired: %s" % (crt_path, naft)

    return TAG_OK, "S/MIME"


def _check_subscriber(sub, certs, certdir):
    """Dispatch one subscriber to the right per-type check."""
    kind = _classify(sub)

    if kind == "disabled":
        return TAG_SKIP, "disabled"
    if kind == "transport":
        return TAG_SKIP, "transport (no key needed)"
    if kind == "S/MIME":
        return _check_smime(sub, certdir)
    return _check_openpgp(sub, certs)


def _use_color():
    # Piped output must stay byte-for-byte grep-able; NO_COLOR per
    # https://no-color.org lets users opt out on a terminal too.
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _label(sub):
    # Names let admins share the report with people who don't know
    # every subscriber's address by heart; list.yaml requires them.
    return "%s <%s>" % (sub.name, sub.addr)


def _print_result(tag, sub, width, detail):
    if _use_color():
        tag = "\033[%sm%s\033[0m" % (TAG_COLORS[tag], tag)
    print("%s %-*s %s" % (tag, width, _label(sub), detail))


def _die(msg):
    """Report a fatal pre-check error to stderr and exit 1.

    Used for early-failure paths (missing/unparsable list.yaml,
    schema errors) where there's nothing else worth checking.
    Distinct from the per-subscriber [FAIL] path, which keeps going.
    """
    print("error: %s" % msg, file=sys.stderr)
    sys.exit(1)


def _load_subscribers(listcfg):
    """Parse list.yaml and validate the subscriber schema.

    Returns a dict {addr: Subscriber}. On any schema failure prints a
    single error line and exits 1; the failure shape is not a per-
    subscriber issue and there's nothing else worth checking until the
    file parses.
    """
    try:
        with open(listcfg) as f:
            cfgdict = yaml.safe_load(f)
    except Exception as ex:
        _die("failed to parse %s: %s" % (listcfg, ex))

    if cfgdict is None:
        cfgdict = {}

    if "subscribers" not in cfgdict:
        # An empty subscribers map is valid (a list with no members
        # yet); a missing key is almost certainly a typo.
        _die("%s has no 'subscribers:' section" % listcfg)

    subs_cfg = cfgdict["subscribers"] or {}
    subs = {}
    try:
        for addr, scfg in subs_cfg.items():
            subs[addr] = Subscriber(addr, scfg)
    except SchemaError as ex:
        _die("%s schema: %s" % (listcfg, ex))
    return subs


def main():
    parser = argparse.ArgumentParser(
        description="Validate a kremail list directory.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Run this from a list checkout, or pass the directory as an\n"
            "argument. The tool inspects local files (list.yaml,\n"
            ".pgpkeys/, .certs/) and never contacts a network.\n"
            "\n"
            "With --import-from-keyring, the tool will additionally write\n"
            "missing .pgpkeys/<FPR>.asc files by exporting matching keys\n"
            "from your local gpg keyring.\n"
            "\n"
            "With --update-from-keyring, existing .pgpkeys/<FPR>.asc files\n"
            "are overwritten with the current version from your local gpg\n"
            "keyring.  Use this when a subscriber renews their key, adds a\n"
            "subkey, or extends their expiration date.\n"
            "\n"
            "Both flags may be combined.  Either flag is the one exception\n"
            "to the read-only contract.\n"
            "\n"
            "Requires PyYAML and pysequoia; cryptography is loaded only\n"
            "when at least one subscriber is configured for S/MIME."
        ),
    )
    parser.add_argument(
        "listdir",
        nargs="?",
        default=".",
        help="Path to the list directory (default: current directory).",
    )
    parser.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help="Only print non-OK subscribers and the final summary.",
    )
    parser.add_argument(
        "--import-from-keyring",
        action="store_true",
        help="Write missing .pgpkeys/<FPR>.asc files by exporting matching "
        "keys from your local gpg keyring.",
    )
    parser.add_argument(
        "--update-from-keyring",
        action="store_true",
        help="Overwrite existing .pgpkeys/<FPR>.asc files with the current "
        "version from your local gpg keyring.  Use when a subscriber renews "
        "their key, adds a subkey, or extends their expiration date.",
    )
    args = parser.parse_args()

    listdir = Path(args.listdir).resolve()
    listcfg = listdir / "list.yaml"
    if not listcfg.is_file():
        _die("%s not found" % listcfg)

    subs = _load_subscribers(listcfg)

    keydir = listdir / ".pgpkeys"
    certdir = listdir / ".certs"
    certs = _load_pgp_certs(keydir)
    crts = sorted(certdir.glob("*.crt")) if certdir.is_dir() else []

    updated = {}
    if args.update_from_keyring:
        updated = _auto_update_from_keyring(subs, certs, keydir)

    imported = {}
    if args.import_from_keyring:
        imported = _auto_import_missing(subs, certs, keydir)

    # When not importing, check which missing keys are available locally so
    # we can hint at --import-from-keyring on the relevant [FAIL] lines.
    keyring_available: set[str] = set()
    if not args.import_from_keyring:
        gpg = shutil.which("gpg")
        if gpg:
            for sub in subs.values():
                if (
                    _classify(sub) == "OpenPGP"
                    and sub.fingerprint
                    and sub.fingerprint not in certs
                    and _keyring_has_key(gpg, sub.fingerprint)
                ):
                    keyring_available.add(sub.fingerprint)

    print("Checking %s" % listdir)
    print("  list.yaml:         OK (%d subscribers configured)" % len(subs))
    extras = []
    if imported:
        extras.append("%d auto-imported" % len(imported))
    if updated:
        extras.append("%d auto-updated" % len(updated))
    extra = (" (%s)" % ", ".join(extras)) if extras else ""
    print("  .pgpkeys/ certs:   %d loaded%s" % (len(certs), extra))
    print("  .certs/ files:     %d" % len(crts))
    print()

    n_ok = n_warn = n_skip = n_fail = 0
    # Names vary too much for a fixed column; size it to the longest
    # label, counting every subscriber so --quiet doesn't shift it.
    width = max((len(_label(s)) for s in subs.values()), default=0)
    # Sorted output gives a stable, scannable column.
    for addr in sorted(subs):
        sub = subs[addr]
        tag, detail = _check_subscriber(sub, certs, certdir)
        if sub.fingerprint and sub.fingerprint in imported and tag == TAG_OK:
            detail = "%s (auto-imported)" % detail
        if sub.fingerprint and sub.fingerprint in updated and tag == TAG_OK:
            detail = "%s (auto-updated)" % detail
        if tag == TAG_FAIL and sub.fingerprint in keyring_available:
            detail += " (found in local gpg keyring -- run with --import-from-keyring)"
        if tag == TAG_OK:
            n_ok += 1
            if not args.quiet:
                _print_result(tag, sub, width, detail)
        elif tag == TAG_WARN:
            n_warn += 1
            _print_result(tag, sub, width, detail)
        elif tag == TAG_SKIP:
            n_skip += 1
            if not args.quiet:
                _print_result(tag, sub, width, detail)
        else:
            n_fail += 1
            _print_result(tag, sub, width, detail)

    if updated:
        print()
        print("Auto-updated keys (please `git add` and commit):")
        for _fpr, (path, addr) in sorted(updated.items()):
            try:
                rel = path.relative_to(listdir)
            except ValueError:
                rel = path
            print("  %s  (%s)" % (rel, _label(subs[addr])))

    if imported:
        print()
        print("Auto-imported keys (please `git add` and commit):")
        for _fpr, (path, addr) in sorted(imported.items()):
            try:
                rel = path.relative_to(listdir)
            except ValueError:
                rel = path
            print("  %s  (%s)" % (rel, _label(subs[addr])))

    print()
    print(
        "Summary: %d ok, %d warn, %d skipped, %d failed"
        % (n_ok, n_warn, n_skip, n_fail)
    )

    sys.exit(1 if n_fail else 0)


if __name__ == "__main__":
    main()
