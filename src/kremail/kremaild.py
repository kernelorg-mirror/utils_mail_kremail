#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Thomas Gleixner <tglx@linutronix.de>
#

import fcntl
import os
import pathlib
import signal
import sys
from email import message_from_binary_file, message_from_file
from email.policy import EmailPolicy

from inotify_simple import INotify, flags
from ruamel.yaml import YAML

from kremail.config import KremailConfigException, main_config
from kremail.maillist import maillist


class kremaild:
    """
    The kremail daemon.
    """

    def __init__(self, cfgfile, logger):
        self.logger = logger
        self.enabled = False

        self.cfgfile = cfgfile
        self.yaml = YAML()

        # Maildir related data
        self.inotifier = None
        self.watch_dir = None
        self.newmails = []
        self.failedmails = []

        self.policy = EmailPolicy(utf8=True)

        # Mailing lists
        self.mailinglists = []

        # Signals and related data
        self._should_stop = False
        self._should_reload = False
        self.siginstall()

    # Signals
    def term_handler(self, signum, frame):
        """
        SIGTERM/SIGINT handler. Sets the should_stop flag; the inotify
        read loop polls with a bounded timeout and notices it on the
        next wakeup.
        """
        self._should_stop = True

    def reload_handler(self, signum, frame):
        """
        SIGHUP handler. Sets the should_reload flag; the inotify read
        loop polls with a bounded timeout and notices it on the next
        wakeup.
        """
        self._should_reload = True

    def siginstall(self):
        self.sigset = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        signal.signal(signal.SIGINT, self.term_handler)
        signal.signal(signal.SIGTERM, self.term_handler)
        signal.signal(signal.SIGHUP, self.reload_handler)

    def sigblock(self):
        """
        Blocks the relevant signals during mail processing. After each
        processed mail sigpending() is checked to handle the signals
        gracefully without too much delay.
        """
        signal.pthread_sigmask(signal.SIG_BLOCK, self.sigset)

    def sigunblock(self):
        """
        Unblock the signals again
        """
        signal.pthread_sigmask(signal.SIG_UNBLOCK, self.sigset)

    # The kremail internal queueing
    def queue_newmail(self, path):
        """
        new mail queue. Contains mails which have not been processed.
        Scanned from the 'new' folder in the maildir after setting
        up the async inotifier to make sure that existing entries are
        collected. When the inotify based processing runs new entries
        are added when inotify.process_events() is invoked.

        Duplicate entries are prevented. Also mails in failedmails
        are ignored.
        """
        if path not in self.failedmails and path not in self.newmails:
            self.newmails.append(path)

    def scan_maildir(self):
        """
        Scan all existing mails in maildir/new and maildir/cur (not
        in use yet). The scanning happens after the inotifier was
        installed and before the inotify events are processed. Duplicate
        entries are prevented in the enqeueing function
        """
        mdir = pathlib.Path(self.config.maildir) / "cur"
        for p in mdir.iterdir():
            self.queue_newmail(str(p.resolve()))
        mdir = pathlib.Path(self.config.maildir) / "new"
        for p in mdir.iterdir():
            self.queue_newmail(str(p.resolve()))

    # Inotify related functions
    def install_inotifier(self):
        """
        Install an inotify watch on maildir/new to avoid polling
        the maildir.
        """
        self.inotifier = INotify()
        ndir = pathlib.Path(self.config.maildir) / "new"
        self.watch_dir = ndir.resolve()
        self.inotifier.add_watch(str(self.watch_dir), flags.CREATE | flags.MOVED_TO)

    def stop_inotifier(self):
        """
        Close the inotifier and release its file descriptor. Called
        from the run loop on shutdown or before reconfiguration; not
        called from signal handlers (the bounded read timeout in
        process_events makes that unnecessary and avoids racing with
        a syscall in flight).
        """
        if self.inotifier:
            self.inotifier.close()
            self.inotifier = None
            self.watch_dir = None

    def process_events(self):
        """
        Drain pending inotify events and enqueue any new mail. The
        read timeout bounds how long we sleep between iterations so
        signal handlers (which only set should_stop / should_reload)
        are noticed promptly by the main loop.
        """
        if not self.inotifier:
            return
        for event in self.inotifier.read(timeout=1000):
            self.queue_newmail(str(self.watch_dir / event.name))

    def move_frozen(self, mailfile):
        try:
            txt = "Failed to process mail file %s\n" % (mailfile)
            self.logger.log_warn(txt)
            fname = os.path.basename(mailfile)
            fpath = os.path.join(self.config.mailfrozen, "new")
            fpath = os.path.join(fpath, fname)
            if os.path.isfile(mailfile):
                os.link(mailfile, fpath)
                os.unlink(mailfile)
                txt += "Moved to %s\n" % fpath
                self.logger.log_warn(txt)
        except Exception:
            pass

    def process_msg(self, msg, mailfile):
        # Check whether one of the lists will take it
        claimed = False
        for ml in self.mailinglists:
            if not ml.enabled:
                continue
            dest = ml.get_destination(msg)
            if not dest:
                continue
            claimed = True
            try:
                if ml.process_mail(msg, dest):
                    return 0
                return 2
            except Exception as ex:
                txt = "Failed to process mail file %s\n" % (mailfile)
                self.logger.log_exception(txt, ex)
                break
        if not claimed:
            # Common in pipe mode when the SMTP envelope and the To:
            # header use different domains: postfix accepts on
            # mydestination, but kremail's listaddrs only matches the
            # To: header. Without this warning kremail-pipe exits 1
            # with no output and the operator has no breadcrumb.
            recipients = ", ".join(msg.get_all("To", []) or ["(none)"])
            txt = "No enabled list claimed mail %s; To: %s\n" % (mailfile, recipients)
            self.logger.log_warn(txt)
        return 1

    # The actual mail processing
    def process_mail(self, queue):
        """
        Process the mails which are enqueued on the internal list. Invoked
        with signals disabled. After each processed mail the signals are
        checked.
        """
        while len(queue) and not self._should_stop and not signal.sigpending():
            mailfile = queue.pop()

            # Try to read the mail
            try:
                with open(mailfile, "rb") as f:
                    msg = message_from_binary_file(f, policy=self.policy)
            except Exception:
                self.move_frozen(mailfile)
                continue

            res = self.process_msg(msg, mailfile)

            if res == 0:
                os.unlink(mailfile)
            else:
                self.move_frozen(mailfile)

    def process_mails(self):
        """
        Block signals for mail processing to simplify the mail processing
        as some of the invoked functions are not restarting their syscalls.
        Blocking the syscalls avoids dealing with those exceptions all over
        the place. The mail processing checks for pending signals after each
        mail so the delay for handling them is minimal.
        """
        self.sigblock()
        self.process_mail(self.newmails)
        self.sigunblock()

    # Configuration processing
    def config_list(self, ml):
        """
        Configure a mailing list from the list config file
        """
        try:
            with open(ml.listcfg) as f:
                cfgdict = self.yaml.load(f)
        except Exception as ex:
            txt = "Failed to load list configfile %s" % ml.listcfg
            self.logger.log_exception(txt, ex)
            txt = "Disabling list. Waiting for reconfiguration"
            self.logger.log_warn(txt)
            ml.enabled = False

        # If the list is disabled, nothing else to do than wait
        if not ml.enabled:
            return

        try:
            subscr = cfgdict.get("subscribers", {})
            ml.config_subscribers(subscr)
        except KremailConfigException as ex:
            txt = "list %s disabled. Waiting for reconfiguration" % ml.name
            self.logger.log_exception(txt, ex)
            self.logger.log_warn(txt)
            ml.enabled = False

    def read_config(self):
        """
        Read the main configuration file and analyze it.
        """
        try:
            with open(self.cfgfile) as f:
                cfgdict = self.yaml.load(f)
        except Exception as ex:
            txt = "Failed to load configfile %s." % self.cfgfile
            self.logger.log_exception(txt, ex)
            txt = "Waiting for reconfiguration"
            self.logger.log_warn(txt)
            cfgdict = {}

        # If kremail is disabled, nothing else to do than wait
        self.enabled = cfgdict.get("enabled", False)
        if not self.enabled:
            return

        # Read the configuration
        try:
            self.config = main_config(cfgdict)
        except KremailConfigException as ex:
            txt = "kremail disabled. Waiting for reconfiguration"
            self.logger.log_exception(txt, ex)
            self.enabled = False

        # If kremail is disabled, nothing else to do than wait
        if not self.enabled:
            return

        # Read the mailing list subscribers
        for lcfg in self.config.lists:
            self.config_list(lcfg)

        # Now set up the real mailing lists
        self.mailinglists = []
        for lcfg in self.config.lists:
            ml = maillist(lcfg, self.logger, self.config.use_smtp)
            self.mailinglists.append(ml)

    def show_config(self):
        """
        Show the configuration of this kremail instance including
        the mailing list configurations on stdout.
        """
        self.read_config()
        if not self.enabled:
            print("Disabled")
            return

        warnings = {ml.get_name(): ml.list_key_warnings() for ml in self.mailinglists}
        self.config.show(warnings)

    def show_list_warnings(self):
        """
        Show the list key warnings without the configuration. Each line
        names its list, as there is no list block around it.
        """
        self.read_config()
        if not self.enabled:
            return
        for ml in self.mailinglists:
            for txt in ml.list_key_warnings():
                print("%s: %s" % (ml.get_name(), txt))

    def check_keys(self):
        self.read_config()
        if not self.enabled:
            return
        for ml in self.mailinglists:
            ml.check_keys()

    def reconfigure(self):
        """
        Check for reconfiguration request.
        """
        if not self._should_reload:
            return
        self._should_reload = False

        # Prevent concurrent updates from a notification
        # mechanism or a cronjob. The lock file must outlive this
        # scope and is released when the daemon exits, so we
        # deliberately hold the raw fd rather than use a context
        # manager.
        fd = open("lock", "w")  # noqa: SIM115
        fcntl.flock(fd, fcntl.LOCK_EX)

        self.read_config()

        if not self.enabled:
            return

        for ml in self.mailinglists:
            try:
                ml.start_list()
            except Exception as ex:
                txt = "Failed to start list %s" % (ml.get_name())
                self.logger.log_exception(txt, ex)
                ml.enabled = False

        fcntl.flock(fd, fcntl.LOCK_UN)

    def should_stop(self):
        return self._should_stop

    def check_config(self):
        # Invoke reconfiguration if requested
        self.reconfigure()

        # Wait if configuration is disabled
        while not self.enabled and not self.should_stop():
            signal.pause()
            if not self.should_stop():
                self.reconfigure()

        return self.should_stop()

    # The pipe handling interface
    def handle_pipe(self, cfgupdate):
        self._should_reload = True
        self.reconfigure()

        if not self.enabled:
            return 1

        if cfgupdate:
            return 0

        msg = message_from_file(sys.stdin, policy=self.policy)
        return self.process_msg(msg, "pipe input")

    # The runner
    def run(self):

        # Force configuration reload
        self._should_reload = True

        while not self.should_stop():
            # Check configuration request and eventually wait if disabled
            if self.check_config():
                continue

            # Install inotify watch on the maildir
            self.install_inotifier()
            # Scan for existing mail
            self.scan_maildir()
            self.process_mails()

            while not self._should_stop and not self._should_reload:
                try:
                    self.process_events()
                    self.process_mails()
                except Exception as ex:
                    self.stop_inotifier()
                    self.logger.log_exception("", ex)
                    self._should_stop = True
