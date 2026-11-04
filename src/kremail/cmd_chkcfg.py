#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Thomas Gleixner <tglx@linutronix.de>
#

import os
import sys
from argparse import ArgumentParser
from typing import Any

from kremail.kremaild import kremaild
from kremail.maillist import maillist_checker
from kremail.utils import logger
from kremail.version import __version__


def main():
    parser = ArgumentParser(description="kremail config checker")
    parser.add_argument("config", help="Config file")
    parser.add_argument(
        "--enabled",
        "-e",
        dest="enabled",
        action="store_true",
        help="Show a list of enabled accounts. Implies -lnq",
    )
    parser.add_argument(
        "--list",
        "-l",
        dest="islist",
        action="store_true",
        help="List configuration check",
    )
    parser.add_argument(
        "--nokeys", "-n", dest="nokeys", action="store_true", help="Do not check keys"
    )
    parser.add_argument(
        "--quiet",
        "-q",
        dest="quiet",
        action="store_true",
        help="Quiet mode. Do not output the parsed config",
    )
    parser.add_argument(
        "--verbose", "-v", dest="verbose", action="store_true", help="Verbose logging"
    )
    parser.add_argument(
        "--version", "-V", action="version", version=f"%(prog)s {__version__}"
    )
    args = parser.parse_args()

    if args.enabled:
        args.islist = True
        args.quiet = True
        args.nokeys = True

    log = logger(use_syslog=False, verbose=args.verbose)

    # Change into the directory in which the config file resides
    wdir = os.path.dirname(args.config)
    if len(wdir):
        os.chdir(wdir)
        args.config = os.path.basename(args.config)

    try:
        rd: Any  # kremaild or maillist_checker
        if not args.islist:
            rd = kremaild(args.config, log)
        else:
            rd = maillist_checker(args.config, log)
    except Exception as ex:
        """
        Exceptions which reach here are fatal
        """
        log.log_exception("", ex)
        sys.exit(11)

    try:
        if not args.quiet:
            rd.show_config()
        elif not args.islist:
            # The configuration shows the list key warnings in each list's
            # block. Quiet mode skips it, but must not hide the warnings.
            rd.show_list_warnings()
        if not args.nokeys:
            rd.check_keys()
        if args.enabled:
            rd.show_enabled()
        res = 0
    except Exception as ex:
        """
        Exceptions which reach here are fatal
        """
        log.log_exception("", ex)
        res = 12

    sys.exit(res)


if __name__ == "__main__":
    main()
