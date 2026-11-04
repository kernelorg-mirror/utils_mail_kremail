#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Thomas Gleixner <tglx@linutronix.de>
#
# Mailing list related code

import mailbox
import os
import re
import smtplib
from email.utils import formatdate, getaddresses, parseaddr

from flufl.bounce import all_failures
from ruamel.yaml import YAML

from kremail.config import accounts_config, openpgp_config, smime_config
from kremail.mail import (
    msg_force_msg_id,
    msg_from_string,
    msg_is_autoreply,
    msg_sanitize_incoming,
    msg_set_header,
    send_mail,
    sender_info,
)
from kremail.openpgp import (
    KremailOpenPGPException,
    KremailOpenPGPLibrePGPException,
    openpgp_crypt,
)
from kremail.smime import KremailSmimeException, smime_crypt
from kremail.tracking import account_tracking

DECRYPT_FAILURE_NOTICE = """\
Subject: Your mail to {post} was not delivered
User-Agent: Kremail
Content-Type: text/plain; charset=utf-8
Content-Disposition: inline

The {name} mailing list could not decrypt your message, so it was
not sent to the list.

  Message-ID: {msgid}
  Subject:    {subject}

{reason}
Please fix the problem and send your message again. If you need help,
contact the list administrators: {owner}
"""

DECRYPT_FAILURE_GENERIC = """\
Make sure that you encrypt the message to the OpenPGP key or the S/MIME
certificate of the list ({post}).
"""

DECRYPT_FAILURE_OCB = """\
Your OpenPGP software used the OCB encryption format. This format is
only part of LibrePGP (GnuPG), not of the OpenPGP standard (RFC 9580),
and the list can't decrypt it.

GnuPG 2.4 uses OCB when the list key says that it supports it, so you
need an updated list key. You don't need to change your settings. The
list administrators got a report about this mail. Import the updated
list key when they send it to you, or ask them for it. Then check what
GnuPG sends:

  echo test | gpg -e -r {post} 2>/dev/null \\
      | gpg --list-packets 2>/dev/null | grep -E '^:(encrypted|aead)'

The output must show ":encrypted data packet:". If it still shows
":aead encrypted packet:", make sure that your mail client uses the
same keyring, and that the "force-ocb" option is not in
~/.gnupg/gpg.conf or /etc/gnupg/gpg.conf.
"""

mustquote = re.compile(r'[][\\()<>@,:;".]')
escapedquote = re.compile(r'[\\"]')


class maillist:
    """
    A class representing a mailing list

    The list is configured by a preconfigured config item.
    """

    def __init__(self, listcfg, logger, use_smtp):
        self.logger = logger
        self.config = listcfg
        self.enabled = listcfg.enabled
        self.use_smtp = use_smtp

        self.smime = None
        if self.config.smime.enabled:
            try:
                self.smime = smime_crypt(self.config.smime, self.config.listaccount)
            except Exception as ex:
                if self.enabled:
                    txt = "Failed to enable smime. Disabling list %s" % (listcfg.name)
                    self.logger.log_exception(txt, ex)
                self.enabled = False
                return

        self.openpgp = None
        try:
            self.openpgp = openpgp_crypt(self.config.openpgp, self.config.listaccount)
        except Exception as ex:
            if self.enabled:
                txt = "Failed to enable openpgp. Disabling list %s" % (listcfg.name)
                self.logger.log_exception(txt, ex)
            self.enabled = False
            return

        self.tracking = account_tracking(self.config.tracking, logger)

    def get_name(self):
        return self.config.name

    def list_key_warnings(self):
        if not self.openpgp:
            return []
        return self.openpgp.list_key_warnings()

    def start_list(self):
        if not self.config.enabled:
            return

        # Log only: handle_log() below would mail these to the admins on
        # every reload, and in pipe mode for every incoming mail.
        for txt in self.list_key_warnings():
            self.logger.log("%s: %s\n" % (self.get_name(), txt))

        # Initilize the tracker and get the accounts which want
        # a welcome mail sent to them
        welcome = self.tracking.tracking_init(self.config.subscribers)
        for acc in welcome:
            self.send_welcome_mail(acc)
            # Failure to encrypt to the receipient disables the account
            # temporarily
            if acc.enabled:
                self.tracking.enable_account(acc)

        # If exceptions happened tell the administrator
        self.handle_log()

    def send_plain_mail(self, msg, account):
        """
        Only ever use for admin mails which contain no content!
        """
        try:
            send_mail(
                msg,
                account,
                self.config.listaddrs.owner,
                self.config.listaddrs.bounce,
                {},
                self.use_smtp,
                self.logger,
            )
        except smtplib.SMTPRecipientsRefused as ex:
            # Admin mails go out after the subscribers already got theirs.
            # One refused admin address must not freeze the mail file, or
            # reprocessing it would send duplicates to every subscriber.
            txt = "SMTP refused recipient %s" % (account.addr)
            self.logger.log_exception(txt, ex)

    def encrypt(self, msg_plain, account):
        """
        Encrypt plain text message for the account or return the plain text
        message when the account has the 'use_transport' option set. The
        latter is used for delivery to admin accounts on the machine or the
        protected network and for transport based security to mail providers
        like gmail which manage the recipients S/MIME key and do server
        side decryption anyway (shudder).
        """
        msg = msg_from_string(msg_plain.as_string())
        if self.smime and account.use_smime:
            self.smime.encrypt(msg, account)
        elif not account.use_transport:
            self.openpgp.encrypt(msg, account)
        return msg

    def send_encrypted_mail(self, msg_plain, account, mfrom, origfrom=None):
        try:
            msg_out = self.encrypt(msg_plain, account)
            send_mail(
                msg_out,
                account,
                mfrom,
                self.config.listaddrs.bounce,
                self.config.listheaders,
                self.use_smtp,
                self.logger,
                origfrom,
            )

        except (KremailOpenPGPException, KremailSmimeException) as ex:
            """
            OpenPGP and S/MIME exceptions are not fatal. If they happen
            then in most cases the key/cert is not valid. Freeze the
            subscribers account. The log handling will inform the
            administrator about the problem.
            """
            txt = "Failed to encrypt mail to %s" % (account.addr)
            self.logger.log_exception(txt, ex)
            if account in self.config.subscribers.values():
                txt = "Account frozen: %s\n" % (account.addr)
                self.logger.log_warn(txt)
                account.enabled = False
                self.tracking.freeze_account(account)

        except smtplib.SMTPRecipientsRefused as ex:
            # Only this one address is affected, so keep delivering to the
            # others. Wider SMTP failures must still propagate: if they
            # were caught, the mail file would be deleted although no one
            # got the mail.
            txt = "SMTP refused recipient %s" % (account.addr)
            self.logger.log_exception(txt, ex)

    def prepare_mail_msg(self, txt):
        """
        Prepare a mail message from a string. Used for sending
        template based mails to subscribers and admins.
        """
        msg = msg_from_string(txt)
        # Force a message id and set the date header
        msg_force_msg_id(msg, self.config.listaddrs.post)
        msg_set_header(msg, "Date", formatdate())
        return msg

    def send_welcome_mail(self, account):
        # Read the template and replace the optional $NAME
        # placeholder with the subscribers name
        with open(self.config.templates.welcome) as f:
            txt = f.read()
        txt = txt.replace("$NAME", account.name)
        msg = self.prepare_mail_msg(txt)
        self.send_encrypted_mail(msg, account, self.config.listaddrs.post)

    def send_decrypt_failure_notice(self, msg, mfrom, ex):
        """
        Tell a known sender that their mail could not be decrypted.
        Unknown senders get nothing: the From: header is easy to forge,
        and the list must not send mail to any address a stranger picks.
        """
        account = self.config.subscribers.find(mfrom)
        if not account:
            account = self.config.admins.find(mfrom)
        if not account or not account.enabled:
            return

        if isinstance(ex, KremailOpenPGPLibrePGPException):
            reason = DECRYPT_FAILURE_OCB
        else:
            reason = DECRYPT_FAILURE_GENERIC
        listaddrs = self.config.listaddrs
        msgid = msg.get("Message-Id")
        txt = DECRYPT_FAILURE_NOTICE.format(
            name=self.config.name,
            post=listaddrs.post,
            owner=listaddrs.owner,
            msgid=msgid or "<No ID>",
            subject=msg.get("Subject", ""),
            reason=reason.format(post=listaddrs.post),
        )
        notice = self.prepare_mail_msg(txt)
        # Lets the sender's mail client show the notice next to their mail
        if msgid:
            msg_set_header(notice, "In-Reply-To", msgid)
        # From the owner address, so replies reach the admins, not the list
        self.send_encrypted_mail(notice, account, listaddrs.owner)

    def archive_mail(self, msg, incoming=False, admin=False):
        """
        Archive mail depending on configuration.
        """
        if incoming and self.config.archives.incoming:
            f = self.config.archives.m_encr
        elif admin and self.config.archives.plain:
            f = self.config.archives.m_admin
        elif not admin and self.config.archives.plain:
            f = self.config.archives.m_list
        else:
            return
        mbox: mailbox.Maildir | mailbox.mbox
        if self.config.archives.mdir:
            mbox = mailbox.Maildir(f, create=True)
        else:
            mbox = mailbox.mbox(f, create=True)
        mbox.add(msg)
        mbox.close()

    def decrypt_mail(self, msg, sinfo):
        """
        Decrypt mail after sanitizing it from HTML and outlook magic
        and decoding base64 transport.
        """
        msg_sanitize_incoming(msg)

        msg_plain = None
        if self.smime:
            msg_plain = self.smime.decrypt(msg, sinfo)
        if not msg_plain:
            msg_plain = self.openpgp.decrypt(msg, sinfo)
        return msg_plain

    def disable_subscribers(self, addrs, msgid):
        """
        Disable subscribers in @addrs. Emit a warning when an address is
        newly disabled. Update state tracking.
        Admins are informed via log handling
        """
        for addr in addrs:
            addr = addr.decode()
            acc = self.config.subscribers.get(addr)
            if acc:
                if acc.enabled:
                    acc.enabled = False
                    txt = "Freezing account due to permanent failure %s\n" % addr
                    self.logger.log_warn(txt)
                self.tracking.freeze_account(acc)
            else:
                txt = "Trying to freeze non existing account %s.\n" % addr
                txt += "  Message-ID: %s\n" % msgid
                self.logger.log_warn(txt)

    def modsubject(self, msg, prefix):
        """
        Add a prefix to the subject. Used for administrator mails to inform
        about the nature of the information, e.g. Moderation, Bounces etc.
        """
        subj = prefix + msg["Subject"]
        msg_set_header(msg, "Subject", subj)

    def is_subscribed(self, mfrom):
        r = self.config.subscribers.has_account(mfrom)
        return r or self.config.admins.has_account(mfrom)

    def moderate(self, msg, dest, mfrom):
        """
        If the list is moderated make sure that the sender of a mail
        is subscribed or an administrator. This checks also aliases.
        """
        if not self.config.moderated:
            return False

        if not self.is_subscribed(mfrom):
            self.modsubject(msg, "[MODERATED] ")
            dest.toadmin = True
            dest.accounts = self.config.admins

    def check_bounces(self, msg, dest):
        """
        Catch bounces and autoreply messages.
        """
        temp_fail, perm_fail = all_failures(msg)

        # Disable all permanent failing addresses
        self.disable_subscribers(perm_fail, msg.get("Message-Id"))

        # If this is a bounce, send it to the admins
        if len(temp_fail) or len(perm_fail):
            if len(temp_fail):
                self.modsubject(msg, "[TEMPFAIL] ")
            if len(perm_fail):
                self.modsubject(msg, "[FROZEN] ")
            dest.toadmin = True
            dest.accounts = self.config.admins

        if msg_is_autoreply(msg):
            self.modsubject(msg, "[AUTOREPLY] ")
            dest.toadmin = True
            dest.accounts = self.config.admins

    def mangle_from(self, msg, name, mfrom):
        """
        If @name is non-empty then replace the 'From:' header with:

          '@name via list-name' <list-name@list.domain>

        If @name is empty mangle the email address @mfrom by replacing
        '@' with at and setting the 'From:' header to:

          '@mfrom via list-name' <list-name@list.domain>
        """
        if not len(name):
            name = mfrom.replace("@", " at ")

        # Compose the display name
        name = "%s via %s" % (name, self.config.name)

        # Check whether it must be quoted
        #
        # email.utils.formataddr() fails to do so for non-ascii display
        # names which causes some email-clients to display completely
        # nonsensical names. Especially for the typical big corporate
        # "name, surname" patterns as the resulting header entry becomes
        #
        #   From: =?utf-8?q?NAME?=, =?utf-8?q?SURNAME?= <n@doma.in>
        # which some clients render as:
        #  NAME@$SOMEMADEUPDOMAIN, SURNAME <n@doma.in>
        #
        # instead of
        #   From: =?utf-8?q?NAME=2C_SURNAME?= <n.doma.in>
        # which they correctly render as:
        #  "NAME, SURNAME" <n@doma.in>
        #
        if mustquote.search(name):
            name = escapedquote.sub(r"\\\g<0>", name)
            name = '"%s"' % name

        # The result is correcly handled by msg['From'] = result
        return "%s <%s>" % (name, self.config.listaddrs.post)

    def do_process_mail(self, msg, dest):

        msgid = msg.get("Message-Id", "<No ID>")
        msgto = msg.get("To")
        origfrom = msg.get("From")
        name, msgfrom = parseaddr(origfrom)
        sinfo = sender_info(msg)

        # Archive the incoming mail
        self.archive_mail(msg, incoming=True)
        # Destination was already established. Check for bounces first
        self.check_bounces(msg, dest)
        # Check for moderation
        self.moderate(msg, dest, msgfrom)

        try:
            msg_plain = self.decrypt_mail(msg, sinfo)
        except Exception as ex:
            txt = "Failed to decrypt incoming %s to %s\n" % (msgid, msgto)
            self.logger.log_exception(txt, ex)
            # The notice is a courtesy. If sending it fails, the admins
            # must still get the report about the decryption failure.
            try:
                self.send_decrypt_failure_notice(msg, msgfrom, ex)
            except Exception as nex:
                txt = "Failed to send decrypt failure notice to %s\n" % msgfrom
                self.logger.log_exception(txt, nex)
            return False

        self.archive_mail(msg_plain, admin=dest.toadmin)

        mfrom = self.mangle_from(msg, name, msgfrom)

        # Save sender information in the outgoing message?
        if self.config.attach_sender_info:
            # Only do so for non-subscribers
            if not self.is_subscribed(msgfrom):
                sinfo.store_in_msg(msg_plain)

        for account in dest.accounts.values():
            if not account.enabled:
                continue
            self.send_encrypted_mail(msg_plain, account, mfrom, origfrom)
        return True

    def handle_log(self):
        """
        If the logger captured warnings send them to the list admin(s)
        """
        if not len(self.logger.warnings):
            return

        # Clear the buffer before sending, so that problems with sending
        # this report go into the next report instead of being lost.
        warnings = self.logger.warnings
        self.logger.warnings = ""

        with open(self.config.templates.admin) as f:
            txt = f.read()
        txt += "\n\n%s" % warnings
        msg = self.prepare_mail_msg(txt)

        self.logger.log_debug("Sending warnings to admins\n")

        for account in self.config.admins.values():
            if not account.enabled:
                continue
            # Use the bounce address as from ...
            self.send_plain_mail(msg, account)

    def process_mail(self, msg, dest):
        txt = "Processing %s mail: %s\n" % (self.config.name, msg.get("Message-ID"))
        self.logger.log_debug(txt)
        res = self.do_process_mail(msg, dest)
        # Send out any warning which might have happened to the admins
        self.handle_log()
        return res

    def get_destination(self, msg):
        # Handle the case where someone put several addresses on To:

        for _name, to in getaddresses(msg.get_all("To", [])):
            dest = self.config.listaddrs.get_destination(
                to, self.config.admins, self.config.subscribers
            )
            if dest:
                msg_set_header(msg, "To", to)
                return dest
        return None

    def check_keys(self):
        """
        Check and validate subscriber keys
        """
        for account in self.config.subscribers.values():
            if not account.enabled:
                continue
            if account.use_smime and self.smime:
                self.smime.check_cert(account)
            elif not account.use_transport:
                self.openpgp.check_key(account)


class maillist_checker:
    """
    Trivial wrapper around the list to check and show the subscriber
    configuration.
    """

    def __init__(self, configfile, logger):
        self.logger = logger
        try:
            with open(configfile) as f:
                cfgdict = YAML().load(f)
        except Exception as ex:
            txt = "Failed to load list configfile %s" % configfile
            logger.log_exception(txt, ex)
            return

        self.accounts = accounts_config(cfgdict.get("subscribers", {}), "")

    def show_config(self):
        if self.accounts:
            print("Subscribers:")
            self.accounts.show(2)

    def show_enabled(self):
        if not self.accounts:
            return

        subs = {}
        for account in self.accounts.values():
            if not account.enabled:
                continue
            subs[account.name] = account.addr

        for name in sorted(subs.keys()):
            print("%-40s %s" % (name, subs[name]))

    def check_keys(self):
        if not self.accounts:
            return

        openpgpcfg = openpgp_config(os.getcwd(), {})
        openpgp = openpgp_crypt(openpgpcfg, None, checkkey=False)

        smimecfg = smime_config(os.getcwd(), {})
        smime = smime_crypt(smimecfg, None, checkkey=False)

        for account in self.accounts.values():
            if not account.enabled:
                continue
            try:
                if account.use_smime:
                    smime.check_cert(account)
                elif not account.use_transport:
                    openpgp.check_key(account)
            except Exception as ex:
                self.logger.log(str(ex) + "\n")
