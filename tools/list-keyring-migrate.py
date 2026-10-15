#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Konstantin Ryabitsev <konstantin@linuxfoundation.org>
#
# Convert a legacy remail list directory's GnuPG keyring
# (.gnupg/pubring.kbx) into kremail's per-fingerprint
# .pgpkeys/<FPR>.asc layout.
#
# Operates in place on the supplied list directory:
#   - exports each public key from .gnupg into .pgpkeys/<FPR>.asc
#   - cross-checks fingerprints against list.yaml subscribers
#   - moves .gnupg -> .legacy-gnupg so kremail cannot accidentally
#     reuse the old keyring
#
# Does NOT migrate private key material. If this list directory was
# the source of truth for the list's own keypair, export the secret
# key into the *base* config's .pgpkeys/<list-addr>.asc by hand after
# running this tool. (Private keys must not live in the per-list
# .pgpkeys/, which is shared with list admins via git.)

import argparse
import os
import subprocess
import sys

from ruamel.yaml import YAML


def list_fingerprints(homedir):
    """Return all primary-key fingerprints (uppercase hex) in homedir."""
    cmd = ["gpg", "--homedir", homedir, "--list-keys", "--with-colons"]
    res = subprocess.run(  # noqa: S603, S607 — gpg on $PATH by design
        cmd, capture_output=True, text=True, check=True
    )
    fprs = []
    in_pub = False
    for line in res.stdout.splitlines():
        cols = line.split(":")
        if not cols:
            continue
        if cols[0] == "pub":
            in_pub = True
        elif cols[0] in ("sub", "uid", "uat"):
            in_pub = False
        elif cols[0] == "fpr" and in_pub and len(cols) > 9:
            fprs.append(cols[9])
            in_pub = False
    return fprs


def _key_listing(homedir, fpr):
    """Return a human-readable key listing header for fpr.

    Uses --list-options no-show-uid-validity so the output matches the
    format used by kernel.org's pgpkeys.git (no trust-level brackets on
    uid lines).  Fingerprint lines are compacted to remove the internal
    spaces that GnuPG 2.2+ inserts, again matching that reference format.
    """
    cmd = [
        "gpg",
        "--homedir",
        homedir,
        "--list-options",
        "no-show-uid-validity",
        "--list-keys",
        "--fingerprint",
        "--with-subkey-fingerprints",
        fpr,
    ]
    res = subprocess.run(  # noqa: S603, S607 — gpg on $PATH by design
        cmd, capture_output=True, text=True, check=True
    )
    lines = []
    for line in res.stdout.splitlines():
        stripped = line.lstrip()
        # Fingerprint lines are all hex + spaces after the leading indent.
        # Compact them to the unspaced 40-char form.
        if stripped and all(c in "0123456789ABCDEFabcdef " for c in stripped):
            indent = len(line) - len(stripped)
            lines.append(" " * indent + stripped.replace(" ", ""))
        else:
            lines.append(line)
    return "\n".join(lines).strip()


def export_key(homedir, fpr, dest_path):
    """Export public key for fpr to dest_path in pgpkeys.git-style format.

    The file begins with a human-readable key listing (matching the format
    at https://git.kernel.org/pub/scm/docs/kernel/pgpkeys.git/), followed
    by a blank line and the minimal ASCII-armored public key block.
    """
    cmd = [
        "gpg",
        "--homedir",
        homedir,
        "--export-options",
        "export-minimal",
        "--armor",
        "--export",
        fpr,
    ]
    res = subprocess.run(  # noqa: S603, S607 — gpg on $PATH by design
        cmd, capture_output=True, check=True
    )
    if not res.stdout.strip():
        return False
    header = _key_listing(homedir, fpr)
    with open(dest_path, "wb") as f:
        f.write(header.encode())
        f.write(b"\n\n")
        f.write(res.stdout)
    return True


def gather_subscriber_fingerprints(list_yaml_path):
    """Read list.yaml; return {fpr_upper: [addr, ...]} for openpgp subscribers.

    The value is a list because two subscribers can legitimately share a
    fingerprint (e.g. work and personal addresses for the same person).
    """
    if not os.path.isfile(list_yaml_path):
        return {}
    yaml = YAML()
    with open(list_yaml_path) as f:
        data = yaml.load(f) or {}
    subs = data.get("subscribers") or {}
    out: dict[str, list[str]] = {}
    for addr, acc in subs.items():
        if not isinstance(acc, dict):
            continue
        if acc.get("use_smime") or acc.get("use_transport"):
            continue
        fpr = acc.get("fingerprint")
        if fpr:
            out.setdefault(fpr.upper(), []).append(addr)
    return out


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Convert a remail list directory's GnuPG keyring "
            "(.gnupg/pubring.kbx) into kremail's per-fingerprint "
            ".pgpkeys/<FPR>.asc layout. Operates in place."
        ),
    )
    parser.add_argument(
        "listdir",
        nargs="?",
        default=".",
        help="Path to the remail list directory (default: current directory)",
    )
    args = parser.parse_args()

    listdir = os.path.abspath(args.listdir)
    if not os.path.isdir(listdir):
        print('error: "%s" is not a directory' % listdir, file=sys.stderr)
        return 2

    homedir = os.path.join(listdir, ".gnupg")
    legacy = os.path.join(listdir, ".legacy-gnupg")
    keydir = os.path.join(listdir, ".pgpkeys")
    list_yaml_path = os.path.join(listdir, "list.yaml")

    if not os.path.isdir(homedir):
        print('error: "%s" not found' % homedir, file=sys.stderr)
        return 2
    if os.path.exists(legacy):
        print(
            'error: "%s" already exists; refusing to overwrite' % legacy,
            file=sys.stderr,
        )
        return 2
    if os.path.isdir(keydir) and any(os.scandir(keydir)):
        print(
            'error: "%s" already contains files; refusing to overwrite' % keydir,
            file=sys.stderr,
        )
        return 2

    expected = gather_subscriber_fingerprints(list_yaml_path)

    print("Reading keyring at %s" % homedir)
    fprs = list_fingerprints(homedir)
    if not fprs:
        print("error: no public keys found in %s" % homedir, file=sys.stderr)
        return 1

    os.makedirs(keydir, exist_ok=True)

    matched = []
    extras = []
    for fpr in fprs:
        path = os.path.join(keydir, "%s.asc" % fpr)
        if not export_key(homedir, fpr, path):
            print("  skipped %s (no output from gpg)" % fpr)
            continue
        addrs = expected.pop(fpr, None)
        if addrs:
            matched.append((fpr, addrs))
            print("  exported %s  (%s)" % (fpr, ", ".join(addrs)))
        else:
            extras.append(fpr)
            print("  exported %s  (not in list.yaml)" % fpr)

    if expected:
        print()
        print("WARNING: subscriber fingerprints with no key in keyring:")
        for fpr, addrs in sorted(expected.items()):
            print("  %s  %s" % (fpr, ", ".join(addrs)))

    if extras:
        print()
        print("Note: %d key(s) in keyring not referenced by list.yaml" % len(extras))
        print("      (likely the list's own keypair, or historical material)")

    total = len(matched) + len(extras)
    print()
    print("Wrote %d key(s) to %s" % (total, keydir))

    os.rename(homedir, legacy)
    print("Moved %s -> %s" % (homedir, legacy))

    print()
    print("NOTE: only public keys were exported. If this directory held the")
    print("list's own secret key, write it to the BASE config's .pgpkeys/")
    print("(not this per-list .pgpkeys/, which is shared with list admins).")
    print("The base file is named by the list's address, e.g.:")
    print()
    print("    gpg --homedir=%s --export-secret-keys --armor \\" % legacy)
    print("        <list-fingerprint> > <base>/.pgpkeys/<list-addr>.asc")

    return 0


if __name__ == "__main__":
    sys.exit(main())
