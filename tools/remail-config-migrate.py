#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Konstantin Ryabitsev <konstantin@linuxfoundation.org>
#
# Migrate a remail configuration tree to kremail format.
#
# Copies <source> to <dest> and rewrites YAML files in place:
#   - remail.yaml -> kremail.yaml (base config file rename)
#   - "gpg:" block -> "openpgp:" (in base and per-list configs)
#   - "gpg_plain:" account option -> "openpgp_plain:"
#   - Drop obsolete options: pgp_backend, gpgbinary, always_trust
#
# Does NOT migrate private key material. remail stored keys in GnuPG
# keyrings (.gnupg/pubring.kbx); kremail uses per-fingerprint ASCII
# armored .asc files in .pgpkeys/. The tool prints instructions for
# exporting keys after the YAML migration completes.

import argparse
import os
import shutil
import sys

from ruamel.yaml import YAML

yaml = YAML()
yaml.preserve_quotes = True

OBSOLETE_OPENPGP_KEYS = ("pgp_backend", "gpgbinary", "always_trust")


def drop_obsolete_openpgp(block, label):
    if not block:
        return
    for key in OBSOLETE_OPENPGP_KEYS:
        if key in block:
            print('  %s: dropping obsolete "%s"' % (label, key))
            del block[key]


def rename_gpg_block(data, label):
    """Rename "gpg" -> "openpgp" and strip obsolete keys from within."""
    if data is None or "gpg" not in data:
        return
    data["openpgp"] = data.pop("gpg")
    print('  %s: renamed "gpg" -> "openpgp"' % label)
    drop_obsolete_openpgp(data["openpgp"], "%s/openpgp" % label)


def rename_accounts(accounts, label):
    """Rename gpg_plain -> openpgp_plain in each account entry."""
    if not accounts:
        return
    for addr, acc in accounts.items():
        if not isinstance(acc, dict):
            continue
        if "gpg_plain" in acc:
            acc["openpgp_plain"] = acc.pop("gpg_plain")
            print("  %s/%s: gpg_plain -> openpgp_plain" % (label, addr))


def migrate_list_body(body, label):
    """Migrate a list body (inline within main config, or a list.yaml)."""
    if not body:
        return
    # Per-list "gpg:" override (uncommon but supported)
    rename_gpg_block(body, label)
    rename_accounts(body.get("listaccount"), "%s/listaccount" % label)
    rename_accounts(body.get("admins"), "%s/admins" % label)
    rename_accounts(body.get("subscribers"), "%s/subscribers" % label)


def migrate_main(data, label):
    """Migrate a base config file (remail.yaml -> kremail.yaml)."""
    if not data:
        return
    rename_gpg_block(data, label)
    lists = data.get("lists") or {}
    for listname, listcfg in lists.items():
        migrate_list_body(listcfg, "%s/lists/%s" % (label, listname))


def load_yaml(path):
    with open(path) as f:
        return yaml.load(f)


def save_yaml(data, path):
    with open(path, "w") as f:
        yaml.dump(data, f)


def print_key_migration_hint(dst):
    print()
    print("YAML migration complete.")
    print()
    print("IMPORTANT: Private key material was NOT migrated.")
    print("  remail stored keys in GnuPG keyrings (.gnupg/pubring.kbx).")
    print("  kremail stores each key as a .asc file in .pgpkeys/, named")
    print("  by fingerprint.")
    print()
    print("  For each list, export keys from the legacy keyring:")
    print()
    print("    cd %s/lists/<listname>" % dst)
    print("    mkdir -p .pgpkeys")
    print("    gpg --homedir=.gnupg --list-keys --with-colons \\")
    print("      | awk -F: '$1==\"fpr\"{print $10}' \\")
    print("      | while read fpr; do")
    print("          gpg --homedir=.gnupg --export-options export-minimal \\")
    print('            --armor --export "$fpr" > .pgpkeys/"$fpr".asc')
    print("        done")
    print()
    print("  Export the list's secret key into the same .asc file")
    print("  (kremail reads both halves from one file):")
    print()
    print("    gpg --homedir=.gnupg --export-secret-keys --armor \\")
    print("        <list-fingerprint> >> .pgpkeys/<list-fingerprint>.asc")
    print()
    print("  Once .pgpkeys/ is populated, the .gnupg/ directory can be")
    print("  removed.")


def main():
    parser = argparse.ArgumentParser(
        description="Migrate a remail configuration tree to kremail format.",
    )
    parser.add_argument("source", help="Existing remail config directory")
    parser.add_argument("dest", help="Target kremail config directory (must not exist)")
    args = parser.parse_args()

    src = os.path.abspath(args.source)
    dst = os.path.abspath(args.dest)

    if not os.path.isdir(src):
        print('error: source "%s" is not a directory' % src, file=sys.stderr)
        return 2
    if os.path.exists(dst):
        print('error: destination "%s" already exists' % dst, file=sys.stderr)
        return 2

    src_main = os.path.join(src, "remail.yaml")
    if not os.path.isfile(src_main):
        print(
            'error: "%s" not found. Is "%s" a remail config directory?'
            % (src_main, src),
            file=sys.stderr,
        )
        return 2

    print("Copying %s -> %s" % (src, dst))
    shutil.copytree(src, dst)

    # Rename remail.yaml -> kremail.yaml, then migrate in place.
    dst_remail = os.path.join(dst, "remail.yaml")
    dst_kremail = os.path.join(dst, "kremail.yaml")
    os.rename(dst_remail, dst_kremail)
    print("Renamed remail.yaml -> kremail.yaml")

    data = load_yaml(dst_kremail)
    migrate_main(data, "kremail.yaml")
    save_yaml(data, dst_kremail)

    listsdir = os.path.join(dst, "lists")
    if os.path.isdir(listsdir):
        for listname in sorted(os.listdir(listsdir)):
            list_yaml = os.path.join(listsdir, listname, "list.yaml")
            if not os.path.isfile(list_yaml):
                continue
            print("Migrating lists/%s/list.yaml" % listname)
            data = load_yaml(list_yaml)
            migrate_list_body(data, "lists/%s/list.yaml" % listname)
            save_yaml(data, list_yaml)

    print_key_migration_hint(dst)
    return 0


if __name__ == "__main__":
    sys.exit(main())
