#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Konstantin Ryabitsev <konstantin@linuxfoundation.org>
#
# Find all keys in your gpg keyring that carry a third-party
# certification you issued using a weak hash algorithm (SHA-1,
# MD5, RIPEMD-160), and emit the gpg(1) command sequence to
# re-sign them with SHA-512.
#
# Background: OpenPGP cross-signatures (certifications) made before
# ~2018 typically used SHA-1. Modern Sequoia-based tools (kremail,
# sq) reject these under StandardPolicy, so your WoT trust paths
# through affected keys break silently.
#
# This tool is the certifier-side sibling of rebind-modern-hash.py,
# which handles the keyholder-side problem (fixing a key's own UID
# and subkey self-signatures). Here we fix YOUR certifications on
# OTHER people's keys.
#
# Workflow:
#
#   1. Scan your keyring (auto-detects your signing key):
#        resign-modern-hash.py
#        resign-modern-hash.py --signer <FPR>   # if you have multiple keys
#
#   2. Review the printed status. Copy-paste the recipe into your
#      shell. Or use --execute to run the commands after a single
#      y/N prompt.
#
#   3. Verify the result:
#        resign-modern-hash.py --verify [--signer <FPR>]
#
# IMPORTANT: the recipe uses --force-sign-key. Without that flag,
# gpg --quick-sign-key silently does nothing when any sig from the
# issuer already exists on a UID -- which is precisely our case.
#
# Old SHA-1 sig packets remain in the target cert after re-signing;
# the new SHA-512 sig supersedes them by creation timestamp. Run
# `gpg --edit-key <FPR> clean` on the target to prune stale packets.
#
# Requires only gpg(1) -- no python OpenPGP library needed.

import argparse
import datetime
import os
import re
import shlex
import shutil
import subprocess
import sys
from typing import NoReturn

# OpenPGP fingerprints are 40 hex chars (V4) or 64 hex chars (V5).
_FPR_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")

# RFC 4880 §9.4 hash algorithm IDs that Sequoia's StandardPolicy
# rejects on binding signatures. Anything not in this set is modern.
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

# RFC 4880 §5.2.1 sig class codes for third-party certifications.
# gpg formats exportable sigs with trailing 'x'; local sigs have no 'x'.
EXPORTABLE_CERT_CLASSES = {"10x", "11x", "12x", "13x"}
LOCAL_CERT_CLASSES = {"10", "11", "12", "13"}
CERT_REVOC_CLASSES = {"30x", "30"}
ALL_CERT_CLASSES = EXPORTABLE_CERT_CLASSES | LOCAL_CERT_CLASSES | CERT_REVOC_CLASSES

# Hex class prefix → gpg --default-cert-level value (0..3).
CLASS_TO_LEVEL = {"10": 0, "11": 1, "12": 2, "13": 3}

TARGET_HASH = "SHA512"

TAG_OK = "[ OK ]"
TAG_WEAK = "[WEAK]"
TAG_SKIP = "[SKIP]"

# Per gnupg/doc/DETAILS, field 2 validity flags for dead UIDs.
SKIP_VALIDITIES = {"r": "revoked", "e": "expired", "i": "invalid"}

# RFC 4880 §9.1 public-key algorithm IDs.
# DSA (17) and Elgamal (16) are legacy algorithms; re-signing onto them
# would only extend the life of certs that modern implementations already
# distrust. RSA variants 1/2/3 are acceptable only at >= 2048 bits.
_DSA_ELGAMAL_ALGOS = {16, 17}
_RSA_ALGOS = {1, 2, 3}
MIN_RSA_BITS = 2048


def _die(msg: str) -> NoReturn:
    print("error: %s" % msg, file=sys.stderr)
    sys.exit(2)


def _gpg_bin():
    gpg = shutil.which("gpg")
    if gpg is None:
        _die("gpg not found in PATH; install gpg first")
    return gpg


def _run_gpg(gpg, args, check=True):
    """Run gpg and return the CompletedProcess.

    With check=True (default) a non-zero exit calls _die(). Pass
    check=False to inspect the return code yourself (used in
    --execute mode where signing failures are per-key, not fatal).
    """
    proc = subprocess.run(  # noqa: S603
        [gpg, *args],
        capture_output=True,
        check=False,
    )
    if check and proc.returncode != 0:
        msg = proc.stderr.decode(errors="replace").strip() or "(no stderr)"
        _die("gpg %s failed (rc=%d): %s" % (" ".join(args[:2]), proc.returncode, msg))
    return proc


def _find_signer(gpg, explicit_fpr):
    """Return the certifier's primary key fingerprint.

    Uses --signer if provided; otherwise auto-detects from secret keys.
    Exits with an error if zero or multiple secret keys are found.
    """
    if explicit_fpr:
        fpr = explicit_fpr.replace(" ", "").replace(":", "")
        if not _FPR_RE.match(fpr):
            _die("invalid fingerprint %r (expected 40 or 64 hex chars)" % explicit_fpr)
        return fpr

    res = _run_gpg(gpg, ["--with-colons", "--list-secret-keys"])
    fprs = []
    pending_primary = False
    for line in res.stdout.decode().splitlines():
        fields = line.split(":")
        if not fields:
            continue
        if fields[0] == "sec":
            pending_primary = True
        elif fields[0] in ("ssb", "pub", "sub"):
            pending_primary = False
        elif fields[0] == "fpr" and pending_primary:
            fp = fields[9] if len(fields) > 9 else ""
            if fp:
                fprs.append(fp)
            pending_primary = False

    if not fprs:
        _die("no secret keys found in keyring; use --signer FPR")
    if len(fprs) == 1:
        return fprs[0]
    candidates = "\n".join("  %s" % f for f in fprs)
    _die(
        "multiple secret keys found; pass --signer FPR to select one:\n%s" % candidates
    )


def _unescape_uid(s):
    """Decode gpg --with-colons field 10 escape sequences."""
    return s.replace("\\x3a", ":").replace("\\\\", "\\").replace("\\n", "\n")


def _parse_keyring_sigs(output):
    """Parse `gpg --with-colons --list-sigs` for the whole keyring.

    Returns a list of key-entry dicts, one per primary key:
      primary_fpr     -- full fingerprint string
      primary_keyid   -- last 16 chars of primary_fpr
      primary_uid     -- label of the first UID (for display)
      uids            -- list of UID dicts (see below)

    Each UID dict:
      label           -- uid string (or '<image attribute>' for uat)
      validity        -- gpg validity letter ('r', 'e', 'i', ...)
      is_attr         -- True for user-attribute (photo) packets
      sigs            -- list of sig dicts

    Each sig dict:
      issuer_keyid    -- field 5 from gpg colons (16 hex chars)
      created         -- creation timestamp (int)
      sig_class       -- e.g. '13x', '13', '30x'
      hash_id         -- RFC 4880 hash algorithm id (int)
    """
    entries = []
    current = None
    current_uid = None
    awaiting_primary_fpr = False

    def _flush_uid():
        nonlocal current_uid
        if current is not None and current_uid is not None:
            current["uids"].append(current_uid)
        current_uid = None

    for line in output.splitlines():
        fields = line.split(":")
        if not fields:
            continue
        rec = fields[0]

        if rec == "pub":
            _flush_uid()
            if current is not None:
                entries.append(current)
            current = {
                "primary_fpr": "",
                "primary_keyid": "",
                "primary_uid": "",
                "primary_validity": fields[1] if len(fields) > 1 else "",
                "primary_bits": int(fields[2])
                if len(fields) > 2 and fields[2].isdigit()
                else 0,
                "primary_algo": int(fields[3])
                if len(fields) > 3 and fields[3].isdigit()
                else 0,
                "uids": [],
            }
            current_uid = None
            awaiting_primary_fpr = True

        elif rec == "fpr":
            fp = fields[9] if len(fields) > 9 else ""
            if current is not None and awaiting_primary_fpr and fp:
                current["primary_fpr"] = fp
                current["primary_keyid"] = fp[-16:]
                awaiting_primary_fpr = False

        elif rec == "uid":
            if current is None:
                continue
            _flush_uid()
            label = _unescape_uid(fields[9] if len(fields) > 9 else "?")
            current_uid = {
                "label": label,
                "validity": fields[1] if len(fields) > 1 else "",
                "is_attr": False,
                "sigs": [],
            }
            if not current["primary_uid"]:
                current["primary_uid"] = label

        elif rec == "uat":
            if current is None:
                continue
            _flush_uid()
            current_uid = {
                "label": "<image attribute>",
                "validity": fields[1] if len(fields) > 1 else "",
                "is_attr": True,
                "sigs": [],
            }

        elif rec == "sub":
            # Subkeys follow UIDs; we don't inspect subkey binding sigs.
            _flush_uid()

        elif rec == "sig" and current_uid is not None:
            issuer_keyid = fields[4] if len(fields) > 4 else ""
            created_raw = fields[5] if len(fields) > 5 else ""
            sig_class = fields[10] if len(fields) > 10 else ""
            hash_raw = fields[15] if len(fields) > 15 else ""
            current_uid["sigs"].append(
                {
                    "issuer_keyid": issuer_keyid,
                    "created": int(created_raw) if created_raw.isdigit() else 0,
                    "sig_class": sig_class,
                    "hash_id": int(hash_raw) if hash_raw.isdigit() else 0,
                }
            )

    _flush_uid()
    if current is not None:
        entries.append(current)

    return entries


def _classify_uid_cert(uid, signer_keyid, primary_keyid=None):
    """Return (status, latest_sig_or_None, cert_level_or_None).

    Examines the certifier's most recent sig on this UID and returns:
      'strong'                -- latest sig uses a modern hash
      'weak_exportable'       -- latest sig is exportable and uses a weak hash
      'weak_local'            -- latest sig is local-only and uses a weak hash
      'revoked_by_issuer'     -- certifier has revoked their certification
      'unsigned'              -- certifier has not signed this UID
      'skipped_<reason>'      -- UID is revoked / expired / invalid
      'skipped_weak_binding'  -- UID's own self-sig uses a weak hash; resigning
                                 it would be pointless (Sequoia still rejects it)

    cert_level is the gpg --default-cert-level integer (0..3), only
    meaningful for weak_* and strong statuses.

    primary_keyid, when provided, is the 16-char key ID of the target key's
    primary key. Used to find the UID's self-binding signature and detect
    weak bindings before doing any certifier-sig analysis.
    """
    skip = SKIP_VALIDITIES.get(uid.get("validity", ""))
    if skip:
        return ("skipped_%s" % skip, None, None)

    if primary_keyid is not None:
        self_sigs = [
            s
            for s in uid["sigs"]
            if s["issuer_keyid"].upper() == primary_keyid.upper()
            and s["sig_class"] in (EXPORTABLE_CERT_CLASSES | LOCAL_CERT_CLASSES)
        ]
        if self_sigs:
            latest_self = max(self_sigs, key=lambda s: s["created"])
            if latest_self["hash_id"] in WEAK_HASH_IDS:
                return ("skipped_weak_binding", None, None)

    candidates = [
        s
        for s in uid["sigs"]
        if s["issuer_keyid"].upper() == signer_keyid.upper()
        and s["sig_class"] in ALL_CERT_CLASSES
    ]
    if not candidates:
        return ("unsigned", None, None)

    latest = max(candidates, key=lambda s: s["created"])

    if latest["sig_class"] in CERT_REVOC_CLASSES:
        return ("revoked_by_issuer", latest, None)

    # Map hex class prefix to cert level (strip trailing 'x').
    class_prefix = latest["sig_class"].rstrip("x")
    level = CLASS_TO_LEVEL.get(class_prefix, 0)

    if latest["hash_id"] in WEAK_HASH_IDS:
        is_local = latest["sig_class"] not in EXPORTABLE_CERT_CLASSES
        return ("weak_local" if is_local else "weak_exportable", latest, level)
    return ("strong", latest, level)


def _analyze_key_certs(entry, signer_keyid):
    """Summarize the certifier's certification status on one key.

    Returns a dict describing which UIDs need re-signing and at what
    level, along with metadata for status display and recipe generation.
    """
    all_live_labels = set()  # non-skipped, non-attr UID labels
    weak_exportable = []  # UID labels needing --quick-sign-key
    weak_local = []  # UID labels needing --quick-lsign-key
    max_level = 0
    any_signed = False
    uid_summaries = []

    for uid in entry["uids"]:
        status, sig, level = _classify_uid_cert(
            uid, signer_keyid, entry["primary_keyid"]
        )

        if not uid["is_attr"] and not status.startswith("skipped"):
            all_live_labels.add(uid["label"])

        if status not in ("unsigned",) and not status.startswith("skipped"):
            any_signed = True

        uid_summaries.append(
            {
                "label": uid["label"],
                "is_attr": uid["is_attr"],
                "status": status,
                "sig": sig,
                "level": level,
            }
        )

        if uid["is_attr"]:
            continue

        if status == "weak_exportable":
            weak_exportable.append(uid["label"])
            max_level = max(max_level, level or 0)
        elif status == "weak_local":
            weak_local.append(uid["label"])
            max_level = max(max_level, level or 0)

    # Use whole-key form (no [uid] args) only when every live UID is
    # being re-signed. Otherwise list the specific UIDs to avoid
    # over-signing UIDs the certifier never originally touched.
    use_whole_key_exp = bool(weak_exportable) and (
        set(weak_exportable) >= all_live_labels
    )
    use_whole_key_local = bool(weak_local) and (set(weak_local) >= all_live_labels)

    return {
        "has_weak": bool(weak_exportable or weak_local),
        "has_weak_exportable": bool(weak_exportable),
        "has_weak_local": bool(weak_local),
        "any_signed": any_signed,
        "max_level": max_level,
        "weak_exportable_uids": weak_exportable,
        "weak_local_uids": weak_local,
        "use_whole_key_exportable": use_whole_key_exp,
        "use_whole_key_local": use_whole_key_local,
        "uid_summaries": uid_summaries,
    }


def _hash_label(sig):
    if sig is None:
        return "(none)"
    return HASH_NAMES.get(sig["hash_id"], "id=%d" % sig["hash_id"])


def _orig_sig_date(analysis):
    """Return ISO-8601 date of the earliest weak certification sig, or None."""
    dates = [
        us["sig"]["created"]
        for us in analysis["uid_summaries"]
        if us["status"] in ("weak_exportable", "weak_local") and us["sig"] is not None
    ]
    if not dates:
        return None
    return (
        datetime.datetime.fromtimestamp(min(dates), tz=datetime.timezone.utc)
        .date()
        .isoformat()
    )


def _key_strength_skip(entry):
    """Return a human-readable skip reason if the primary key is too weak, else None.

    DSA and Elgamal keys are always skipped -- they are legacy algorithms.
    RSA keys below 2048 bits are skipped regardless of hash strength.
    Modern ECC keys (EdDSA, ECDSA, ECDH, X25519) are always accepted.
    """
    algo = entry.get("primary_algo", 0)
    bits = entry.get("primary_bits", 0)
    if algo in _DSA_ELGAMAL_ALGOS:
        return "legacy algo (DSA/Elgamal)"
    if algo in _RSA_ALGOS and bits < MIN_RSA_BITS:
        return "RSA-%d < %d bits" % (bits, MIN_RSA_BITS)
    return None


def _recipe_args(entry, analysis, include_local):
    """Yield (gpg_args_list, is_local) for each required signing command.

    Yields one tuple per gpg invocation needed (usually one per key,
    two if the key has both exportable and local weak sigs).
    """
    fpr = entry["primary_fpr"].upper()

    def _args(subcommand, uids):
        cmd = [
            "--cert-digest-algo",
            TARGET_HASH,
            "--default-cert-level",
            str(analysis["max_level"]),
            "--force-sign-key",
            subcommand,
            fpr,
        ]
        cmd.extend(uids)
        return cmd

    if analysis["has_weak_exportable"]:
        if analysis["use_whole_key_exportable"]:
            yield (_args("--quick-sign-key", []), False)
        else:
            yield (_args("--quick-sign-key", analysis["weak_exportable_uids"]), False)

    if include_local and analysis["has_weak_local"]:
        if analysis["use_whole_key_local"]:
            yield (_args("--quick-lsign-key", []), True)
        else:
            yield (_args("--quick-lsign-key", analysis["weak_local_uids"]), True)


def _args_to_cmd(gpg_args):
    """Format a gpg args list as a printable shell command string."""
    return "gpg " + " ".join(shlex.quote(a) for a in gpg_args)


def _print_recipe(gpg, weak_keys, include_local, signer_fpr):
    """Print the gpg command sequence to re-sign all weak certifications."""
    n = len(weak_keys)
    print()
    print(
        "To re-sign %d key%s with %s, run the commands below in your shell."
        % (n, "s" if n != 1 else "", TARGET_HASH)
    )
    print("Your signing key must be available (smartcard or local secret key);")
    print("expect one PIN/touch prompt per key in --execute mode.\n")

    n_exportable = sum(1 for _, a in weak_keys if a["has_weak_exportable"])
    n_local = sum(1 for _, a in weak_keys if a["has_weak_local"])

    if n_exportable:
        print(
            "# %d exportable certification%s:"
            % (n_exportable, "s" if n_exportable != 1 else "")
        )
        for entry, analysis in weak_keys:
            if not analysis["has_weak_exportable"]:
                continue
            date = _orig_sig_date(analysis) or "unknown"
            print("# %s, originally signed on %s" % (entry["primary_uid"], date))
            for gpg_args, is_local in _recipe_args(entry, analysis, include_local):
                if not is_local:
                    print(_args_to_cmd(gpg_args))
        print()

    if n_local and include_local:
        print("# %d local certification%s:" % (n_local, "s" if n_local != 1 else ""))
        for entry, analysis in weak_keys:
            if not analysis["has_weak_local"]:
                continue
            date = _orig_sig_date(analysis) or "unknown"
            print("# %s, originally signed on %s" % (entry["primary_uid"], date))
            for gpg_args, is_local in _recipe_args(entry, analysis, include_local):
                if is_local:
                    print(_args_to_cmd(gpg_args))
        print()
    elif n_local and not include_local:
        print(
            "# %d local certification%s skipped (re-run with --include-local)."
            % (n_local, "s" if n_local != 1 else "")
        )
        print()

    print("Then verify the result:")
    print("  %s --verify --signer %s" % (sys.argv[0], signer_fpr.upper()))


def _execute_resigns(gpg, weak_keys, include_local, signer_fpr):
    """Run gpg to re-sign all weak certifications after a y/N prompt."""
    n = len(weak_keys)
    try:
        answer = input(
            "\nRe-sign %d key%s with %s from %s? [y/N] "
            % (n, "s" if n != 1 else "", TARGET_HASH, signer_fpr.upper()[-16:])
        )
    except (EOFError, KeyboardInterrupt):
        print()
        print("Aborted.")
        sys.exit(0)

    if answer.strip().lower() != "y":
        print("Aborted.")
        sys.exit(0)

    print()
    n_ok = 0
    n_fail = 0
    for entry, analysis in weak_keys:
        fpr = entry["primary_fpr"].upper()
        shortfpr = fpr[-16:]
        label = entry["primary_uid"] or "?"
        key_ok = True
        for gpg_args, _is_local in _recipe_args(entry, analysis, include_local):
            proc = _run_gpg(gpg, gpg_args, check=False)
            if proc.returncode != 0:
                err = proc.stderr.decode(errors="replace").strip()
                print("  [FAIL] %s  %s" % (shortfpr, label))
                print("         gpg error: %s" % err, file=sys.stderr)
                key_ok = False
        if key_ok:
            print("  [ OK ] %s  %s" % (shortfpr, label))
            n_ok += 1
        else:
            n_fail += 1

    print()
    print("Done: %d re-signed, %d failed." % (n_ok, n_fail))
    if n_fail:
        print("Re-run without --execute to see the recipe for failed keys.")


def _write_batch_file(path, weak_keys, include_local, signer_fpr):
    """Write a self-contained shell script to re-sign all weak certs and export them.

    The script ends with a gpg --armor --export command covering every FPR in
    the recipe, so the maintainer can send the resulting .asc file back to the
    certifier for keyring import.
    """
    stem = os.path.splitext(path)[0]
    asc_name = os.path.basename(stem) + ".asc"

    n_exportable = sum(1 for _, a in weak_keys if a["has_weak_exportable"])
    n_local = sum(1 for _, a in weak_keys if a["has_weak_local"] and include_local)

    lines = [
        "#!/bin/sh",
        "# Generated by resign-modern-hash.py on %s"
        % datetime.date.today().isoformat(),
        "# Certifier: %s" % signer_fpr.upper(),
        "#",
        "# Review and edit to remove any keys you do not care to re-certify.",
        "# Your primary Certify ([C]) secret key must be available.",
        "# Once done, the resulting .asc file should contain the updated keys",
        "# that can be sent to the keyring maintainer for keyring updates.",
        "",
        "set -e",
        "",
    ]

    if n_exportable:
        lines.append(
            "# --- %d exportable certification%s ---"
            % (n_exportable, "s" if n_exportable != 1 else "")
        )
        lines.append("")
        for entry, analysis in weak_keys:
            if not analysis["has_weak_exportable"]:
                continue
            date = _orig_sig_date(analysis) or "unknown"
            lines.append("# %s, originally signed on %s" % (entry["primary_uid"], date))
            for gpg_args, is_local in _recipe_args(entry, analysis, include_local):
                if not is_local:
                    lines.append(_args_to_cmd(gpg_args))
            lines.append("")

    if n_local:
        lines.append(
            "# --- %d local certification%s ---"
            % (n_local, "s" if n_local != 1 else "")
        )
        lines.append("")
        for entry, analysis in weak_keys:
            if not analysis["has_weak_local"]:
                continue
            date = _orig_sig_date(analysis) or "unknown"
            lines.append("# %s, originally signed on %s" % (entry["primary_uid"], date))
            for gpg_args, is_local in _recipe_args(entry, analysis, include_local):
                if is_local:
                    lines.append(_args_to_cmd(gpg_args))
            lines.append("")

    recipe_fprs = [entry["primary_fpr"].upper() for entry, _ in weak_keys]
    lines += [
        "# --- Export re-signed keys ---",
        "# Send %s to the keyring maintainer for import." % asc_name,
        "gpg --armor --export \\",
    ]
    for fpr in recipe_fprs:
        lines.append("    %s \\" % fpr)
    lines += [
        "    > %s" % shlex.quote(asc_name),
        'echo "Re-signed keys exported to %s -- send it to the keyring maintainer."'
        % asc_name,
        "",
    ]

    with open(path, "w") as fh:
        fh.write("\n".join(lines))

    print("Batch file written to: %s" % path)
    print("After running it, send %s to the keyring maintainer." % asc_name)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Find third-party certifications you issued with a weak hash "
            "and emit gpg(1) commands to re-sign them with SHA-512."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "This tool is the certifier-side sibling of rebind-modern-hash.py.\n"
            "Where that tool fixes a keyholder's own self-signatures, this one\n"
            "fixes YOUR certifications on other people's keys.\n"
            "\n"
            "The printed recipe uses --force-sign-key, which is required to\n"
            "actually re-issue a sig when one from you already exists. Without\n"
            "it, gpg --quick-sign-key silently does nothing.\n"
            "\n"
            "Old SHA-1 sig packets stay in the target cert after re-signing\n"
            "(new SHA-512 sig supersedes by timestamp). Run\n"
            "  gpg --edit-key <FPR> clean\n"
            "on each target to prune stale packets once done.\n"
        ),
    )
    parser.add_argument(
        "--signer",
        metavar="FPR",
        help=(
            "Fingerprint of your signing key. Auto-detected if you have "
            "exactly one secret key in your keyring."
        ),
    )
    parser.add_argument(
        "--include-local",
        action="store_true",
        help=(
            "Also re-issue local (non-exportable) certifications using "
            "--quick-lsign-key. Default: local sigs are tagged [SKIP] "
            "and excluded from the recipe to avoid accidentally promoting "
            "a deliberately non-exportable sig to exportable."
        ),
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help=(
            "Run the gpg commands immediately after a single y/N prompt "
            "instead of printing a recipe. Your signing key must be "
            "available; expect one PIN/touch prompt per key."
        ),
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help=(
            "Report weak certifications without printing a recipe. "
            "Exits 1 if any remain, 0 if all are modern. Useful as a "
            "post-resign check."
        ),
    )
    parser.add_argument(
        "--target-fpr",
        metavar="FPR",
        action="append",
        help=(
            "Restrict the scan to specific target key fingerprints. "
            "Repeatable. Useful for piecewise rollout."
        ),
    )
    parser.add_argument(
        "--batch-file",
        metavar="FILE",
        help=(
            "Write a self-contained shell script with the re-sign recipe to FILE "
            "(typically resign-keys.sh). The script ends with a gpg --armor --export "
            "command for all re-signed keys so the maintainer can send the resulting "
            ".asc file to the keyring maintainer for import. Implies recipe mode; "
            "cannot be combined with --execute."
        ),
    )
    args = parser.parse_args()

    if args.batch_file and args.execute:
        _die("--batch-file and --execute are mutually exclusive")

    gpg = _gpg_bin()

    target_set = None
    if args.target_fpr:
        target_set = set()
        for raw in args.target_fpr:
            fpr = raw.replace(" ", "").replace(":", "").upper()
            if not _FPR_RE.match(fpr):
                _die(
                    "invalid --target-fpr %r (expected full 40/64-char fingerprint)"
                    % raw
                )
            target_set.add(fpr)

    signer_fpr = _find_signer(gpg, args.signer)
    signer_keyid = signer_fpr[-16:]

    print("Certifier: %s" % signer_fpr.upper())
    print()

    print("Scanning keyring...", end="", flush=True)
    res = _run_gpg(gpg, ["--with-colons", "--list-sigs"])
    entries = _parse_keyring_sigs(res.stdout.decode("utf-8", errors="replace"))
    print(" %d key%s." % (len(entries), "s" if len(entries) != 1 else ""))
    print()

    weak_keys = []  # list of (entry, analysis) needing action

    for entry in entries:
        efpr = entry["primary_fpr"].upper()
        if efpr == signer_fpr.upper():
            continue  # skip own key
        if target_set and efpr not in target_set:
            continue

        analysis = _analyze_key_certs(entry, signer_keyid)

        if not analysis["any_signed"] and not analysis["has_weak"]:
            continue  # certifier never touched this key; skip silently

        shortfpr = efpr[-16:]
        label = entry["primary_uid"] or "?"

        dead = SKIP_VALIDITIES.get(entry.get("primary_validity", ""))
        if dead:
            print("  %s %s  key %s  %s" % (TAG_SKIP, shortfpr, dead, label))
            continue

        too_weak = _key_strength_skip(entry)
        if too_weak:
            print("  %s %s  key %s  %s" % (TAG_SKIP, shortfpr, too_weak, label))
            continue

        has_actionable_weak = analysis["has_weak_exportable"] or (
            args.include_local and analysis["has_weak_local"]
        )

        if has_actionable_weak:
            # Pick hash label from the first weak sig for display.
            first_weak = next(
                (
                    us
                    for us in analysis["uid_summaries"]
                    if us["status"] in ("weak_exportable", "weak_local")
                    and us["sig"] is not None
                ),
                None,
            )
            hash_label = _hash_label(first_weak["sig"] if first_weak else None)

            n_weak = len(analysis["weak_exportable_uids"]) + (
                len(analysis["weak_local_uids"]) if args.include_local else 0
            )
            local_note = ""
            if analysis["has_weak_local"]:
                if args.include_local:
                    local_note = (
                        " +local" if analysis["has_weak_exportable"] else " local"
                    )
            uid_note = " (%d UIDs)" % n_weak if n_weak > 1 else ""
            print(
                "  %s %s  %-9s  level=%d%s%s  %s"
                % (
                    TAG_WEAK,
                    shortfpr,
                    hash_label,
                    analysis["max_level"],
                    local_note,
                    uid_note,
                    label,
                )
            )
            weak_keys.append((entry, analysis))

        elif analysis["has_weak_local"] and not args.include_local:
            # Local-only weak sigs; not shown in the recipe by default.
            print(
                "  %s %s  local sigs only  (re-run with --include-local)  %s"
                % (TAG_SKIP, shortfpr, label)
            )

        else:
            # All our sigs on this key are strong (or revoked).
            first_strong = next(
                (
                    us
                    for us in analysis["uid_summaries"]
                    if us["status"] == "strong" and us["sig"] is not None
                ),
                None,
            )
            hash_label = _hash_label(first_strong["sig"] if first_strong else None)
            print("  %s %s  %-9s  %s" % (TAG_OK, shortfpr, hash_label, label))

    print()

    if not weak_keys:
        print("All your certifications in this keyring use modern hash algorithms.")
        # An all-OK here was being read as "my key is fine", which this
        # tool never checks; point at the keyholder-side sibling.
        print(
            "\nThis only covers your signatures on other people's keys. To check\n"
            "your own key's self-signatures, run rebind-modern-hash.py (next to\n"
            "this script):\n"
            "  rebind-modern-hash.py --fpr %s" % signer_fpr.upper()
        )
        sys.exit(0)

    n_weak = len(weak_keys)
    print(
        "Found %d key%s with weak certification%s by %s."
        % (
            n_weak,
            "s" if n_weak != 1 else "",
            "s" if n_weak != 1 else "",
            signer_fpr.upper()[-16:],
        )
    )

    if args.verify:
        sys.exit(1)

    if args.execute:
        _execute_resigns(gpg, weak_keys, args.include_local, signer_fpr)
    else:
        _print_recipe(gpg, weak_keys, args.include_local, signer_fpr)
        if args.batch_file:
            _write_batch_file(
                args.batch_file, weak_keys, args.include_local, signer_fpr
            )

    sys.exit(1)


if __name__ == "__main__":
    sys.exit(main())
