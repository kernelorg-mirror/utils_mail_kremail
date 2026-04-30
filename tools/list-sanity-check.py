#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Konstantin Ryabitsev <konstantin@linuxfoundation.org>
#
# Validate a kremail list directory before pushing changes.
#
# Run from a list git checkout (or pass the path) to verify:
#   - list.yaml parses and every account validates against the schema
#   - every subscriber's referenced material is present and usable:
#       OpenPGP: matching cert in .pgpkeys/, address on the cert,
#                not expired, has a policy-valid encryption subkey
#       S/MIME:  matching .certs/<addr>.crt, address matches,
#                within validity window
#
# Designed for list admins to run on a workstation. Only needs the
# kremail Python package installed (or available via PYTHONPATH/uv).
# Exits 0 when every enabled subscriber checks out, 1 otherwise.

import argparse
import contextlib
import io
import sys
from pathlib import Path

from ruamel.yaml import YAML

from kremail.config import (
    KremailListConfigException,
    accounts_config,
    openpgp_config,
    smime_config,
)
from kremail.openpgp import (
    KremailOpenPGPException,
    KremailOpenPGPKeyException,
    openpgp_crypt,
)
from kremail.smime import KremailSmimeException, smime_crypt

# Status tags chosen so the most common terminals align nicely without
# any padding logic: every tag is six characters wide.
TAG_OK = "[ OK ]"
TAG_WARN = "[WARN]"
TAG_FAIL = "[FAIL]"
TAG_SKIP = "[SKIP]"


def _classify(account):
    """Return a short label for what kind of account this is.

    Matches the precedence in kremail.maillist.check_keys: S/MIME wins
    over OpenPGP, and use_transport bypasses key checks entirely.
    """
    if not account.enabled:
        return "disabled"
    if account.use_transport:
        return "transport"
    if account.use_smime:
        return "S/MIME"
    return "OpenPGP"


def _check_subscriber(account, openpgp, smime):
    """Run the per-subscriber check.

    Returns (tag, detail). The OpenPGP path captures stdout to detect
    the weak-UID-binding hint that kremail.openpgp prints when an
    address only matched via a SHA-1-bound UID -- in that case we
    surface a [WARN] so the operator can chase the rebind without the
    sanity check failing.
    """
    kind = _classify(account)

    if kind == "disabled":
        return TAG_SKIP, "disabled"
    if kind == "transport":
        return TAG_SKIP, "transport (no key needed)"

    try:
        if kind == "S/MIME":
            smime.check_cert(account)
            return TAG_OK, "S/MIME"

        # OpenPGP path: check_key() prints to stdout when it falls
        # back to the packet-level UID match (typical for SHA-1
        # self-signed legacy keys). Catch that so we can downgrade
        # the line to [WARN] instead of a silent [OK].
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            openpgp.check_key(account)
        if "weak binding" in buf.getvalue():
            return (
                TAG_WARN,
                "OpenPGP (UID matched only via weak binding signature; "
                "ask the keyholder to rebind)",
            )
        return TAG_OK, "OpenPGP"

    except (
        KremailOpenPGPException,
        KremailOpenPGPKeyException,
        KremailSmimeException,
    ) as ex:
        return TAG_FAIL, "%s: %s" % (kind, ex)
    except Exception as ex:
        # Anything else is a real surprise (a programming error or a
        # malformed cert that slipped past the kremail-side checks).
        # Report with the exception type so the operator can file a
        # bug, but still finish the rest of the subscribers.
        return TAG_FAIL, "%s: unexpected %s: %s" % (kind, type(ex).__name__, ex)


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

    Returns the accounts_config object on success. On any schema
    failure prints a single error line and exits 1; the failure shape
    is not a per-subscriber issue and there's nothing else worth
    checking until the file parses.
    """
    try:
        with open(listcfg) as f:
            cfgdict = YAML().load(f)
    except Exception as ex:
        _die("failed to parse %s: %s" % (listcfg, ex))

    if cfgdict is None:
        cfgdict = {}

    subs = cfgdict.get("subscribers")
    if subs is None:
        # An empty subscribers map is valid (a list with no members
        # yet); a missing key is almost certainly a typo.
        _die("%s has no 'subscribers:' section" % listcfg)

    try:
        return accounts_config(subs, "list.yaml.subscribers")
    except KremailListConfigException as ex:
        _die("%s schema: %s" % (listcfg, ex))


def main():
    parser = argparse.ArgumentParser(
        description="Validate a kremail list directory.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Run this from a list checkout, or pass the directory as an\n"
            "argument. The tool only inspects local files (list.yaml,\n"
            ".pgpkeys/, .certs/) and never contacts a network."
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
    args = parser.parse_args()

    listdir = Path(args.listdir).resolve()
    listcfg = listdir / "list.yaml"
    if not listcfg.is_file():
        _die("%s not found" % listcfg)

    subs = _load_subscribers(listcfg)

    # openpgp_crypt and smime_crypt with checkkey=False skip the
    # account-key bootstrap and just give us the per-account checkers
    # (.check_key / .check_cert). They read .pgpkeys/ and .certs/
    # under the supplied listdir, exactly the layout the daemon sees.
    openpgp = openpgp_crypt(openpgp_config(str(listdir), {}), None, checkkey=False)
    smime = smime_crypt(smime_config(str(listdir), {}), None, checkkey=False)

    print("Checking %s" % listdir)
    print("  list.yaml:         OK (%d subscribers configured)" % len(subs))
    print("  .pgpkeys/ certs:   %d loaded" % len(openpgp.certs))
    crts = list(listdir.glob(".certs/*.crt")) if (listdir / ".certs").is_dir() else []
    print("  .certs/ files:     %d" % len(crts))
    print()

    n_ok = n_warn = n_skip = n_fail = 0
    # Sorted output gives a stable, scannable column.
    for addr in sorted(subs.accounts):
        account = subs.accounts[addr]
        tag, detail = _check_subscriber(account, openpgp, smime)
        if tag == TAG_OK:
            n_ok += 1
            if not args.quiet:
                print("%s %-40s %s" % (tag, addr, detail))
        elif tag == TAG_WARN:
            n_warn += 1
            print("%s %-40s %s" % (tag, addr, detail))
        elif tag == TAG_SKIP:
            n_skip += 1
            if not args.quiet:
                print("%s %-40s %s" % (tag, addr, detail))
        else:
            n_fail += 1
            print("%s %-40s %s" % (tag, addr, detail))

    print()
    print(
        "Summary: %d ok, %d warn, %d skipped, %d failed"
        % (n_ok, n_warn, n_skip, n_fail)
    )

    sys.exit(1 if n_fail else 0)


if __name__ == "__main__":
    main()
