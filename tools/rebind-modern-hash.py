#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Konstantin Ryabitsev <konstantin@linuxfoundation.org>
#
# Help OpenPGP keyholders rebind UIDs and subkeys with a modern hash
# algorithm.
#
# A key generated in the GnuPG era (typically pre-2018) usually has its
# UID self-signatures and subkey binding signatures made with SHA-1.
# Modern Sequoia-based OpenPGP tools (kremail, sq, others) reject those
# bindings under StandardPolicy, so encryption to such keys silently
# fails ("no suitable encryption subkey") and addresses appear to be
# missing from the cert.
#
# This tool reads a public key, reports which UIDs and subkeys are
# weakly bound, and prints the exact gpg(1) command sequence the
# keyholder should run to rebind them with SHA-512. The script never
# modifies your real keyring (file/stdin input goes through a temp
# GNUPGHOME); the keyholder stays in control.
#
# Workflow:
#
#   1. Inspect your key (one of):
#        rebind-modern-hash.py --fpr <FPR>            # uses your gpg keyring
#        rebind-modern-hash.py /path/to/exported-key  # uses a temp keyring
#        gpg --export <FPR> | rebind-modern-hash.py
#
#   2. Copy-paste the printed gpg command sequence into your shell.
#
#   3. Re-run with --verify to confirm:
#        rebind-modern-hash.py --verify --fpr <FPR>
#
#   4. Send the rebound key (gpg --export --armor) to your list admin.
#
# Requires only gpg(1) -- no python OpenPGP library needed.

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any, NoReturn

# OpenPGP fingerprints are 40 hex chars (V4) or 64 hex chars (V5).
# We accept either, with optional 0x prefix and embedded whitespace
# stripped (gpg's keylist output spaces fingerprints in groups of 4).
_FPR_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")

# RFC 4880 §9.4 hash algorithm IDs that Sequoia's StandardPolicy
# rejects on binding signatures. Anything not in this set is treated
# as "modern enough".
WEAK_HASH_IDS = {1, 2, 3}  # MD5, SHA-1, RIPEMD-160
HASH_NAMES = {
    1: "MD5",
    2: "SHA1",
    3: "RIPEMD160",
    8: "SHA256",
    9: "SHA384",
    10: "SHA512",
    11: "SHA224",
    12: "SHA3-256",
    14: "SHA3-512",
}

# RFC 4880 §5.2.1 signature class codes that bind a UID or a subkey
# to the primary key. gpg formats these as "<hex>x" in --with-colons
# output (the trailing 'x' marks the sig as exportable).
UID_BINDING_CLASSES = {"10x", "11x", "12x", "13x", "10", "11", "12", "13"}
SUBKEY_BINDING_CLASSES = {"18x", "18"}

TARGET_HASH = "SHA512"

TAG_OK = "[ OK ]"
TAG_WEAK = "[WEAK]"
TAG_NONE = "[????]"
TAG_SKIP = "[SKIP]"

# Per `gnupg/doc/DETAILS`, field 2 of pub/sub/uid/uat colon records
# is a validity letter. Any item flagged revoked / expired / invalid
# is dead from gpg's point of view -- rebinding a revoked subkey
# would silently fail, and rebinding an expired one with our
# `--quick-set-expire <existing-expiration>` line would either
# resurrect it (if we passed '0') or be a no-op. Skip both.
SKIP_VALIDITIES = {"r": "revoked", "e": "expired", "i": "invalid"}


def _die(msg: str) -> NoReturn:
    print("error: %s" % msg, file=sys.stderr)
    sys.exit(2)


def _gpg_bin():
    gpg = shutil.which("gpg")
    if gpg is None:
        _die("gpg not found in PATH; install gpg first")
    return gpg


def _run_gpg(gpg, args, gnupghome=None, stdin_bytes=None, check=True):
    """Run gpg with optional GNUPGHOME override.

    Returns the CompletedProcess. Errors are surfaced with the gpg
    stderr prefixed by 'gpg: ' so the operator can see what gpg
    actually complained about.
    """
    env = os.environ.copy()
    if gnupghome:
        env["GNUPGHOME"] = gnupghome
    try:
        return subprocess.run(  # noqa: S603
            [gpg, *args],
            env=env,
            input=stdin_bytes,
            capture_output=True,
            check=check,
        )
    except subprocess.CalledProcessError as ex:
        msg = ex.stderr.decode(errors="replace").strip() or "(no stderr)"
        _die("gpg %s failed (rc=%d): %s" % (" ".join(args), ex.returncode, msg))


def _import_to_temp(gpg, key_bytes):
    """Import key bytes into a fresh GNUPGHOME and return (path, fpr).

    The caller removes it with _remove_temp_keyring(). Strict 0o700 mode
    keeps the imported key from leaking to other users on shared
    workstations.
    """
    if not key_bytes:
        _die("no key data provided")
    tmpd = tempfile.mkdtemp(prefix="rebind-modern-hash-")
    os.chmod(tmpd, 0o700)
    _run_gpg(gpg, ["--import"], gnupghome=tmpd, stdin_bytes=key_bytes)
    res = _run_gpg(gpg, ["--with-colons", "--list-keys"], gnupghome=tmpd)
    for line in res.stdout.decode().splitlines():
        fields = line.split(":")
        if fields and fields[0] == "fpr":
            return tmpd, fields[9]
    _die("could not find a fingerprint after importing the key")
    return None  # unreachable; _die exits


def _remove_temp_keyring(gpg, gnupghome):
    """Stop the gpg-agent of a temp keyring, then remove the keyring.

    gpg starts an agent for every GNUPGHOME it uses, and the agent keeps
    running after gpg exits. Some agents also exit when their directory
    goes away, but stopping it with gpgconf doesn't depend on that.
    Never call this for the user's own keyring.
    """
    gpgconf = shutil.which("gpgconf", path=os.path.dirname(gpg)) or shutil.which(
        "gpgconf"
    )
    if gpgconf:
        subprocess.run(  # noqa: S603 -- gpgconf path is shutil.which-validated
            [gpgconf, "--homedir", gnupghome, "--kill", "all"],
            capture_output=True,
            check=False,
        )
    shutil.rmtree(gnupghome, ignore_errors=True)


def _resolve_input(args):
    """Return (gpg_bin, gnupghome_or_None, fpr) for the key to inspect.

    --fpr uses the user's real keyring (no GNUPGHOME override). A path
    or stdin gets imported to a temp keyring so the user's real
    keyring is never touched.
    """
    gpg = _gpg_bin()

    if args.fpr and args.source:
        _die("pass either --fpr or a path/-, not both")

    if args.fpr:
        fpr = args.fpr.replace(" ", "").replace(":", "")
        if not _FPR_RE.match(fpr):
            _die("invalid fingerprint %r (expected 40 or 64 hex chars)" % args.fpr)
        return gpg, None, fpr

    if args.source == "-" or (args.source is None and not sys.stdin.isatty()):
        data = sys.stdin.buffer.read()
        if not data:
            _die("no key data on stdin")
        tmpd, fpr = _import_to_temp(gpg, data)
        return gpg, tmpd, fpr

    if args.source is None:
        _die(
            "provide a key: --fpr <FPR>, a file path, '-' for stdin, or pipe key bytes"
        )

    try:
        with open(args.source, "rb") as fh:
            data = fh.read()
    except OSError as ex:
        _die("could not load %s: %s" % (args.source, ex))
    tmpd, fpr = _import_to_temp(gpg, data)
    return gpg, tmpd, fpr


def _parse_list_sigs(output):
    """Parse `gpg --with-colons --list-sigs` into a structured view.

    Returns (primary_fpr, primary_keyid, items). items is a list of
    dicts in cert order, one per UID / user-attribute / subkey. gpg
    numbers UIDs and subkeys starting from 1 in the order they appear,
    so we increment a counter alongside the parse to produce indices
    the keyholder can paste into --edit-key without recounting.

    Field layout per `gnupg/doc/DETAILS`:
      pub: primary key
      sub: subkey (preceded by `pub`, followed by its `fpr` and sigs)
      uid: user id (field 10 = userid string)
      uat: user attribute
      fpr: full fingerprint of the most recent pub/sub (field 10)
      sig: signature (field 5 = issuer key id, field 6 = creation
           timestamp, field 11 = sig class like '13x' or '18x',
           field 16 = hash algo id)
    """
    primary_fpr = None
    primary_keyid = None
    items: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    awaiting_subkey_fpr = False
    uid_idx = 0
    subkey_idx = 0

    def _flush():
        nonlocal current
        if current is not None:
            items.append(current)
        current = None

    for line in output.splitlines():
        fields = line.split(":")
        if not fields:
            continue
        rec = fields[0]
        if rec == "pub":
            _flush()
            awaiting_subkey_fpr = False
        elif rec == "fpr":
            fp = fields[9] if len(fields) > 9 else ""
            if primary_fpr is None:
                primary_fpr = fp
                primary_keyid = fp[-16:]
            elif awaiting_subkey_fpr and current and current["kind"] == "subkey":
                current["fingerprint"] = fp
                awaiting_subkey_fpr = False
        elif rec == "uid":
            _flush()
            uid_idx += 1
            current = {
                "kind": "uid",
                "validity": fields[1] if len(fields) > 1 else "",
                "label": fields[9] if len(fields) > 9 else "?",
                "gpg_index": uid_idx,
                "sigs": [],
            }
        elif rec == "uat":
            _flush()
            uid_idx += 1
            current = {
                "kind": "user-attr",
                "validity": fields[1] if len(fields) > 1 else "",
                "label": "<image attribute>",
                "gpg_index": uid_idx,
                "sigs": [],
            }
        elif rec == "sub":
            _flush()
            subkey_idx += 1
            expire_raw = fields[6] if len(fields) > 6 else ""
            current = {
                "kind": "subkey",
                "validity": fields[1] if len(fields) > 1 else "",
                "label": "?",
                "fingerprint": "",
                "gpg_index": subkey_idx,
                "expire_unix": int(expire_raw) if expire_raw.isdigit() else 0,
                "sigs": [],
            }
            awaiting_subkey_fpr = True
        elif rec == "sig" and current is not None:
            issuer_keyid = fields[4] if len(fields) > 4 else ""
            created_raw = fields[5] if len(fields) > 5 else ""
            sig_class = fields[10] if len(fields) > 10 else ""
            hash_raw = fields[15] if len(fields) > 15 else ""
            current["sigs"].append(
                {
                    "issuer_keyid": issuer_keyid,
                    "created": int(created_raw) if created_raw.isdigit() else 0,
                    "sig_class": sig_class,
                    "hash_id": int(hash_raw) if hash_raw.isdigit() else 0,
                }
            )
    _flush()

    if primary_fpr is None:
        _die("gpg --list-sigs returned no public key (was the import empty?)")

    return primary_fpr, primary_keyid, items


def _classify(item, primary_keyid):
    """Return ('strong'|'weak'|'none', latest_self_sig_or_None)."""
    if item["kind"] in ("uid", "user-attr"):
        classes = UID_BINDING_CLASSES
    elif item["kind"] == "subkey":
        classes = SUBKEY_BINDING_CLASSES
    else:
        return ("strong", None)

    candidates = [
        s
        for s in item["sigs"]
        if s["sig_class"] in classes
        and s["issuer_keyid"].upper() == (primary_keyid or "").upper()
    ]
    if not candidates:
        return ("none", None)
    latest = max(candidates, key=lambda s: s["created"])
    return ("weak" if latest["hash_id"] in WEAK_HASH_IDS else "strong", latest)


def _hash_label(sig):
    if sig is None:
        return "(none)"
    return HASH_NAMES.get(sig["hash_id"], "id=%d" % sig["hash_id"])


def _skip_reason(item):
    """Return 'revoked'/'expired'/'invalid' or None for an item."""
    return SKIP_VALIDITIES.get(item.get("validity", ""))


def _expire_arg(item):
    """Format the existing subkey expiration for `gpg --quick-set-expire`.

    gpg accepts YYYY-MM-DD or 0 (never). expire_unix == 0 means the
    subkey has no expiration; preserve that semantics by passing '0'.
    """
    exp = item.get("expire_unix") or 0
    if not exp:
        return "0"
    import datetime

    return datetime.datetime.fromtimestamp(exp, datetime.timezone.utc).strftime(
        "%Y-%m-%d"
    )


def _print_status(items, primary_keyid):
    """Print a per-target status line; return only actionable weak items.

    Items whose validity says revoked/expired/invalid are tagged
    [SKIP] and never make it into the weak-lists -- the recipe
    shouldn't try to rebind dead bindings.
    """
    weak_uids = []
    weak_subkeys = []
    label_for = {"uid": "UID", "user-attr": "Img", "subkey": "Sub"}
    for it in items:
        if it["kind"] not in label_for:
            continue
        status, latest = _classify(it, primary_keyid)
        line_label = it["label"]
        if it["kind"] == "subkey":
            line_label = "0x%s" % (it["fingerprint"][-16:] or it["label"])
        skip = _skip_reason(it)
        if skip:
            tag = TAG_SKIP
            line_label = "%s (%s)" % (line_label, skip)
        else:
            tag = {"strong": TAG_OK, "weak": TAG_WEAK, "none": TAG_NONE}[status]
        print(
            "  %s %s #%-2d %-9s  %s"
            % (
                tag,
                label_for[it["kind"]],
                it["gpg_index"],
                _hash_label(latest),
                line_label,
            )
        )
        if status == "weak" and not skip:
            if it["kind"] == "subkey":
                weak_subkeys.append(it)
            else:
                weak_uids.append(it)
    return weak_uids, weak_subkeys


def _print_recipe(primary_fp, weak_uids, weak_subkeys):
    """Print the gpg command sequence to rebind the weak items."""
    print()
    print("To rebind with %s, run the commands below in your shell. The" % TARGET_HASH)
    print("primary key must be available (or your subkeys' secret material;")
    print("smartcards are fine).")
    print()

    fpr = primary_fp.upper()

    weak_real_uids = [u for u in weak_uids if u["kind"] == "uid"]
    weak_attrs = [u for u in weak_uids if u["kind"] != "uid"]

    if weak_real_uids:
        # --quick-set-primary-uid issues a fresh self-signature on the
        # named UID using --cert-digest-algo. Walking each weak UID in
        # turn rebinds every one with SHA-512 with no interactive
        # ceremony (no /dev/tty prompts, no setpref dance). The LAST
        # UID we touch ends up flagged primary, so emit them in an
        # order that leaves the keyholder's preferred primary last.
        print("# Rebind UIDs (%d weak)." % len(weak_real_uids))
        print("# NOTE: the LAST line below ends up flagged as the primary UID.")
        print("# Reorder if a different UID should remain primary.")
        for u in weak_real_uids:
            print(
                "gpg --cert-digest-algo %s --quick-set-primary-uid %s %s"
                % (TARGET_HASH, fpr, shlex.quote(u["label"]))
            )
        print()

    if weak_attrs:
        # Image / user-attribute packets have no userid string, so
        # --quick-set-primary-uid can't address them. Fall back to
        # --edit-key; this is rare in practice (very few legacy keys
        # carry photo IDs), so we don't optimise the UX further.
        print(
            "# %d weak image/user-attribute binding(s) need an interactive rebind:"
            % len(weak_attrs)
        )
        print("gpg --cert-digest-algo %s --edit-key %s" % (TARGET_HASH, fpr))
        for u in weak_attrs:
            print(
                "#   then at the gpg> prompt: uid %d ; primary ; save" % u["gpg_index"]
            )
        print()

    if weak_subkeys:
        # --quick-set-expire is non-interactive and re-signs the subkey
        # binding signature. Pass the existing expiration so we don't
        # silently change it; '0' means "never expires".
        print("# Rebind subkeys (%d weak):" % len(weak_subkeys))
        for sk in weak_subkeys:
            exp = _expire_arg(sk)
            label = "expires %s" % exp if exp != "0" else "never expires"
            print(
                "gpg --cert-digest-algo %s --quick-set-expire %s %s %s  # %s"
                % (TARGET_HASH, fpr, exp, sk["fingerprint"], label)
            )
        print()

    print("Then verify the result:")
    print("  %s --verify --fpr %s" % (sys.argv[0], fpr))
    print()
    print("Once everything reads [ OK ], send the rebound key to your list admin:")
    print("  gpg --export --armor %s > rebound.asc" % fpr)


def _report(args, gpg, gnupghome, fpr):
    """Print the binding status of @fpr and exit with the result."""
    res = _run_gpg(gpg, ["--with-colons", "--list-sigs", fpr], gnupghome=gnupghome)
    primary_fp, primary_keyid, items = _parse_list_sigs(
        res.stdout.decode("utf-8", errors="replace")
    )

    print("Cert: %s" % primary_fp.upper())
    print()
    weak_uids, weak_subkeys = _print_status(items, primary_keyid)
    print()

    if not weak_uids and not weak_subkeys:
        print("All UID and subkey bindings use modern hash algorithms.")
        sys.exit(0)

    print(
        "Found %d weakly-bound UID(s) and %d weakly-bound subkey(s)."
        % (len(weak_uids), len(weak_subkeys))
    )

    if not args.verify:
        _print_recipe(primary_fp, weak_uids, weak_subkeys)

    sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Detect weakly-bound UIDs/subkeys and print a gpg rebind recipe.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Modern Sequoia-based OpenPGP tools (kremail, sq) reject UID and\n"
            "subkey binding signatures made with SHA-1 (typical for keys from\n"
            "the pre-2018 GnuPG era). This tool reports which bindings on a\n"
            "key still use a weak hash, and prints the gpg(1) command sequence\n"
            "the keyholder should run to rebind them with SHA-512.\n"
            "\n"
            "The script never modifies your real keyring -- when given a file\n"
            "or stdin, it imports into a throwaway GNUPGHOME for inspection.\n"
            "After running the printed commands, re-run with --verify to\n"
            "confirm.\n"
        ),
    )
    parser.add_argument(
        "source",
        nargs="?",
        help="Path to a public key file, or '-' to read from stdin.",
    )
    parser.add_argument(
        "--fpr",
        help="Inspect a key already in your gpg keyring, by fingerprint.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Suppress the rebind recipe; just report status. Useful as a "
        "post-rebind check or in CI.",
    )
    args = parser.parse_args()

    gpg, gnupghome, fpr = _resolve_input(args)
    try:
        _report(args, gpg, gnupghome, fpr)
    finally:
        # Only a temp keyring has a gnupghome; --fpr uses the user's own.
        if gnupghome:
            _remove_temp_keyring(gpg, gnupghome)


if __name__ == "__main__":
    main()
