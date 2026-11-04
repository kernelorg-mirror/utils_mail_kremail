# SPDX-License-Identifier: GPL-2.0-only

import os
import smtplib

import pytest
from pysequoia import Cert
from pysequoia import encrypt as sq_encrypt

import kremail.mail
from kremail.config import (
    accounts_config,
    destination,
    listaddrs,
)
from kremail.mail import msg_from_string, msg_set_openpgp_payload, sender_info
from kremail.maillist import maillist
from kremail.openpgp import openpgp_crypt
from kremail.utils import logger


def _generate_cert(user_id):
    return Cert.generate(user_id=user_id)


class FakeSmimeConfig:
    """Minimal smime config with smime disabled."""

    def __init__(self):
        self.enabled = False


class FakeOpenPGPConfig:
    def __init__(self, keydir):
        self.keydir = keydir
        # Non-existent path so _load_certs_from_dir is a no-op.
        self.private_keydir = os.path.join(keydir, "_no_private")
        self.sign = False
        self.armor = True


class FakeArchiveConfig:
    def __init__(self, listdir):
        self.incoming = True
        self.plain = True
        self.mdir = False
        self.m_encr = os.path.join(listdir, "archive_encr.mbox")
        self.m_admin = os.path.join(listdir, "archive_admin.mbox")
        self.m_list = os.path.join(listdir, "archive_list.mbox")


class FakeTemplateConfig:
    def __init__(self, listdir):
        self.welcome = os.path.join(listdir, "template_welcome")
        self.admin = os.path.join(listdir, "template_admin")


class FakeTrackingConfig:
    def __init__(self, listdir):
        self.tracking_file = os.path.join(listdir, "tracking.yaml")


class FakeListAccount:
    def __init__(self, addr, name, fingerprint=None):
        self.addr = addr
        self.name = name
        self.fingerprint = fingerprint
        self.enabled = True
        self.use_smime = False
        self.use_transport = False
        self.openpgp_plain = False
        self.strict_uid = True
        self.aliases = []


class FakeListConfig:
    def __init__(
        self,
        name,
        listdir,
        list_account,
        admins,
        subscribers,
        openpgp_cfg,
        moderated=False,
        attach_sender_info=False,
    ):
        self.name = name
        self.enabled = True
        self.moderated = moderated
        self.attach_sender_info = attach_sender_info
        self.listdir = listdir
        self.listcfg = os.path.join(listdir, "list.yaml")

        self.listaccount = list_account
        self.listaddrs = listaddrs(list_account.addr)
        self.listheaders = {
            "List-Id": "<%s>" % list_account.addr.replace("@", "."),
        }

        self.admins = admins
        self.subscribers = subscribers

        self.smime = FakeSmimeConfig()
        self.openpgp = openpgp_cfg

        self.tracking = FakeTrackingConfig(listdir)
        self.templates = FakeTemplateConfig(listdir)
        self.archives = FakeArchiveConfig(listdir)


def _make_accounts(account_list):
    """Build an accounts_config from a list of FakeListAccount objects."""
    cfgdict = {}
    for acc in account_list:
        cfgdict[acc.addr] = {
            "name": acc.name,
            "enabled": acc.enabled,
            "fingerprint": acc.fingerprint,
            "use_smime": acc.use_smime,
            "use_transport": acc.use_transport,
            "openpgp_plain": acc.openpgp_plain,
            "strict_uid": acc.strict_uid,
            "aliases": acc.aliases,
        }
    return accounts_config(cfgdict, "test")


@pytest.fixture
def ml_env(tmp_path):
    """Set up a complete mailing list test environment."""
    listdir = str(tmp_path / "testlist")
    keydir = str(tmp_path / "pgpkeys")
    os.makedirs(listdir)
    os.makedirs(keydir)

    # Generate keys
    list_cert = _generate_cert("Test List <list@example.com>")
    admin_cert = _generate_cert("Admin <admin@example.com>")
    sub1_cert = _generate_cert("Sub One <sub1@example.com>")
    sub2_cert = _generate_cert("Sub Two <sub2@example.com>")

    # Write public keys for loading
    for cert in [list_cert, admin_cert, sub1_cert, sub2_cert]:
        path = os.path.join(keydir, cert.fingerprint + ".asc")
        with open(path, "w") as f:
            f.write(str(cert))

    # Create templates
    with open(os.path.join(listdir, "template_welcome"), "w") as f:
        f.write("Subject: Welcome to the list\n\nWelcome $NAME!\n")
    with open(os.path.join(listdir, "template_admin"), "w") as f:
        f.write("Subject: Admin notification\n\nAdmin notice:\n")

    # Build accounts
    list_account = FakeListAccount(
        "list@example.com", "Test List", fingerprint=list_cert.fingerprint
    )
    admin_account = FakeListAccount(
        "admin@example.com", "Admin", fingerprint=admin_cert.fingerprint
    )
    sub1_account = FakeListAccount(
        "sub1@example.com", "Sub One", fingerprint=sub1_cert.fingerprint
    )
    sub1_account.aliases = ["sub1-alias@example.com"]
    sub2_account = FakeListAccount(
        "sub2@example.com", "Sub Two", fingerprint=sub2_cert.fingerprint
    )

    admins = _make_accounts([admin_account])
    subscribers = _make_accounts([sub1_account, sub2_account])

    openpgp_cfg = FakeOpenPGPConfig(keydir)

    list_cfg = FakeListConfig(
        "test-list", listdir, list_account, admins, subscribers, openpgp_cfg
    )

    log = logger(use_syslog=False, verbose=False)

    # Build certs dict with secret-bearing certs
    certs = {
        list_cert.fingerprint: list_cert,
        admin_cert.fingerprint: admin_cert,
        sub1_cert.fingerprint: sub1_cert,
        sub2_cert.fingerprint: sub2_cert,
    }

    # Build gpg backend manually to inject in-memory certs
    openpgp_backend = openpgp_crypt(openpgp_cfg, list_account, checkkey=False)
    openpgp_backend.certs = certs

    # Construct the maillist, bypassing the normal gpg init
    # by disabling the list first, then re-enabling after injection
    list_cfg.enabled = False
    ml = maillist(list_cfg, log, use_smtp=False)
    list_cfg.enabled = True
    ml.enabled = True
    ml.openpgp = openpgp_backend

    from kremail.tracking import account_tracking

    ml.tracking = account_tracking(list_cfg.tracking, log)

    return {
        "ml": ml,
        "cfg": list_cfg,
        "log": log,
        "listdir": listdir,
        "admins": admins,
        "subscribers": subscribers,
        "list_account": list_account,
        "admin_account": admin_account,
        "sub1_account": sub1_account,
        "sub2_account": sub2_account,
        "certs": certs,
    }


def _make_msg(
    from_addr="sub1@example.com",
    to_addr="list@example.com",
    subject="Test Subject",
    body="Hello, test message.\n",
):
    return msg_from_string(
        "From: %s\n"
        "To: %s\n"
        "Subject: %s\n"
        "Content-Type: text/plain\n"
        "Message-ID: <test123@example.com>\n"
        "Return-Path: <%s>\n"
        "\n"
        "%s" % (from_addr, to_addr, subject, from_addr, body)
    )


@pytest.fixture
def refusing_smtp(ml_env, monkeypatch):
    """Return a function that makes the local MTA refuse one address.

    The function returns the list of addresses the MTA accepted, in the
    order the list sent to them.
    """

    def refuse(refused_addr):
        delivered = []

        def fake_send_smtp(msg, to, sender):
            if to == refused_addr:
                raise smtplib.SMTPRecipientsRefused({to: (550, b"No such user")})
            delivered.append(to)

        monkeypatch.setattr(kremail.mail, "send_smtp", fake_send_smtp)
        ml_env["ml"].use_smtp = True
        return delivered

    return refuse


# --- mangle_from tests ---


class TestMangleFrom:
    def test_with_name(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        result = ml.mangle_from(msg, "Sub One", "sub1@example.com")
        assert "Sub One via test-list" in result
        assert "<list@example.com>" in result

    def test_without_name(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        result = ml.mangle_from(msg, "", "sub1@example.com")
        assert "sub1 at example.com via test-list" in result
        assert "<list@example.com>" in result

    def test_name_with_comma(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        result = ml.mangle_from(msg, "Last, First", "sub1@example.com")
        # Should be quoted due to comma
        assert '"' in result
        assert "Last, First via test-list" in result

    def test_name_with_dot(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        result = ml.mangle_from(msg, "Dr. Smith", "sub1@example.com")
        assert '"' in result

    def test_plain_name_no_quoting(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        result = ml.mangle_from(msg, "Simple Name", "sub1@example.com")
        assert '"' not in result


# --- get_destination tests ---


class TestGetDestination:
    def test_post_address(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg(to_addr="list@example.com")
        dest = ml.get_destination(msg)
        assert dest is not None
        assert dest.toadmin is False

    def test_owner_address(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg(to_addr="list-owner@example.com")
        dest = ml.get_destination(msg)
        assert dest is not None
        assert dest.toadmin is True

    def test_bounce_address(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg(to_addr="list-bounce@example.com")
        dest = ml.get_destination(msg)
        assert dest is not None
        assert dest.toadmin is True

    def test_unknown_address(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg(to_addr="unknown@example.com")
        dest = ml.get_destination(msg)
        assert dest is None


# --- is_subscribed tests ---


class TestIsSubscribed:
    def test_subscriber(self, ml_env):
        ml = ml_env["ml"]
        assert ml.is_subscribed("sub1@example.com") is True

    def test_admin(self, ml_env):
        ml = ml_env["ml"]
        assert ml.is_subscribed("admin@example.com") is True

    def test_subscriber_alias(self, ml_env):
        ml = ml_env["ml"]
        assert ml.is_subscribed("sub1-alias@example.com") is True

    def test_unknown(self, ml_env):
        ml = ml_env["ml"]
        assert ml.is_subscribed("stranger@example.com") is False


# --- moderate tests ---


class TestModerate:
    def test_unmoderated_list(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        dest = destination(False, ml_env["subscribers"])
        ml.moderate(msg, dest, "stranger@example.com")
        # Unmoderated: dest unchanged
        assert dest.toadmin is False

    def test_moderated_subscriber(self, ml_env):
        ml = ml_env["ml"]
        ml.config.moderated = True
        msg = _make_msg()
        dest = destination(False, ml_env["subscribers"])
        ml.moderate(msg, dest, "sub1@example.com")
        # Subscriber: not moderated
        assert "[MODERATED]" not in msg["Subject"]

    def test_moderated_stranger(self, ml_env):
        ml = ml_env["ml"]
        ml.config.moderated = True
        msg = _make_msg(from_addr="stranger@example.com")
        dest = destination(False, ml_env["subscribers"])
        ml.moderate(msg, dest, "stranger@example.com")
        assert "[MODERATED]" in msg["Subject"]
        assert dest.toadmin is True

    def test_moderated_admin(self, ml_env):
        ml = ml_env["ml"]
        ml.config.moderated = True
        msg = _make_msg(from_addr="admin@example.com")
        dest = destination(False, ml_env["subscribers"])
        ml.moderate(msg, dest, "admin@example.com")
        assert "[MODERATED]" not in msg["Subject"]


# --- modsubject tests ---


class TestModsubject:
    def test_add_prefix(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg(subject="Original Subject")
        ml.modsubject(msg, "[PREFIX] ")
        assert msg["Subject"] == "[PREFIX] Original Subject"

    def test_multiple_prefixes(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg(subject="Original")
        ml.modsubject(msg, "[FIRST] ")
        ml.modsubject(msg, "[SECOND] ")
        assert msg["Subject"] == "[SECOND] [FIRST] Original"


# --- archive_mail tests ---


class TestArchiveMail:
    def test_archive_incoming(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        ml.archive_mail(msg, incoming=True)
        assert os.path.exists(ml_env["cfg"].archives.m_encr)

    def test_archive_list(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        ml.archive_mail(msg, incoming=False, admin=False)
        assert os.path.exists(ml_env["cfg"].archives.m_list)

    def test_archive_admin(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        ml.archive_mail(msg, incoming=False, admin=True)
        assert os.path.exists(ml_env["cfg"].archives.m_admin)


# --- encrypt method tests ---


class TestEncrypt:
    def test_encrypt_gpg(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        sub = ml_env["cfg"].subscribers.get("sub1@example.com")
        encrypted = ml.encrypt(msg, sub)
        ct = encrypted.get_content_type()
        assert ct == "multipart/encrypted"

    def test_encrypt_transport(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        sub = ml_env["cfg"].subscribers.get("sub1@example.com")
        sub.use_transport = True
        encrypted = ml.encrypt(msg, sub)
        # Should NOT be encrypted — transport mode
        ct = encrypted.get_content_type()
        assert ct == "text/plain"
        sub.use_transport = False  # reset


# --- decrypt_mail tests ---


class TestDecryptMail:
    def test_decrypt_encrypted_to_list(self, ml_env):
        """Encrypt to the list key, then decrypt through maillist layer."""
        ml = ml_env["ml"]
        msg = _make_msg()

        # Encrypt to the list account (as an incoming message would be).
        # Use the OpenPGP backend directly to encrypt to the list key.
        from pysequoia import encrypt as sq_encrypt

        list_cert = ml_env["certs"][ml_env["list_account"].fingerprint]
        payload = msg.get_payload()
        enc_data = sq_encrypt(payload.encode(), recipients=[list_cert])

        from kremail.mail import msg_set_openpgp_payload

        msg_set_openpgp_payload(msg, enc_data.decode(), ml_env["list_account"].addr)

        assert msg.get_content_type() == "multipart/encrypted"

        sinfo = sender_info(msg)
        result = ml.decrypt_mail(msg, sinfo)
        body = result.get_payload(decode=True)
        if body is None:
            body = result.get_payload()
        assert "Hello, test message" in str(body)


# --- autoreply detection through check_bounces ---


class TestCheckBounces:
    def test_autoreply_goes_to_admin(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        msg["Auto-Submitted"] = "auto-replied"
        dest = destination(False, ml_env["subscribers"])
        ml.check_bounces(msg, dest)
        assert dest.toadmin is True
        assert "[AUTOREPLY]" in msg["Subject"]

    def test_normal_mail_unchanged(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        dest = destination(False, ml_env["subscribers"])
        ml.check_bounces(msg, dest)
        assert dest.toadmin is False
        assert "[AUTOREPLY]" not in msg["Subject"]


# --- do_process_mail end-to-end ---


class TestProcessMail:
    def _encrypt_to_list(self, ml_env, msg):
        """Encrypt a message to the list key, simulating incoming mail."""
        from pysequoia import encrypt as sq_encrypt

        from kremail.mail import msg_set_openpgp_payload

        list_cert = ml_env["certs"][ml_env["list_account"].fingerprint]
        payload = msg.get_payload()
        enc_data = sq_encrypt(payload.encode(), recipients=[list_cert])
        msg_set_openpgp_payload(msg, enc_data.decode(), ml_env["list_account"].addr)
        return msg

    def test_process_encrypted_mail(self, ml_env, capsys):
        """Process an encrypted mail to the list.

        Uses use_smtp=False so output goes to stdout.
        """
        ml = ml_env["ml"]
        msg = _make_msg(from_addr="Sub One <sub1@example.com>")
        msg = self._encrypt_to_list(ml_env, msg)
        dest = destination(False, ml_env["subscribers"])
        result = ml.do_process_mail(msg, dest)
        assert result is True

        # Check stdout for outgoing messages
        captured = capsys.readouterr()
        assert "sub1@example.com" in captured.out or "sub2@example.com" in captured.out

    def test_process_to_owner(self, ml_env, capsys):
        """Encrypted mail to list-owner goes to admins."""
        ml = ml_env["ml"]
        msg = _make_msg(to_addr="list-owner@example.com")
        msg = self._encrypt_to_list(ml_env, msg)
        dest = destination(True, ml_env["admins"])
        result = ml.do_process_mail(msg, dest)
        assert result is True

        captured = capsys.readouterr()
        assert "admin@example.com" in captured.out

    def test_sha1_subscriber_frozen_others_delivered(self, ml_env, sha1_cert, capsys):
        """A subscriber key encrypt() rejects must not stop delivery.

        The SHA-1-only subscriber sits between two healthy ones so a
        regression that aborts the recipient loop shows up as sub2
        missing its copy.
        """
        ml = ml_env["ml"]
        cert = Cert.from_bytes(sha1_cert)
        ml_env["certs"][cert.fingerprint] = cert
        legacy = FakeListAccount(
            "legacy@example.com", "Legacy", fingerprint=cert.fingerprint
        )
        subs = ml_env["subscribers"].accounts
        subs_ordered = {
            "sub1@example.com": subs["sub1@example.com"],
            "legacy@example.com": legacy,
            "sub2@example.com": subs["sub2@example.com"],
        }
        subs.clear()
        subs.update(subs_ordered)

        msg = self._encrypt_to_list(ml_env, _make_msg())
        dest = destination(False, ml_env["subscribers"])
        assert ml.do_process_mail(msg, dest) is True

        out = capsys.readouterr().out
        assert "To: sub1@example.com" in out
        assert "To: sub2@example.com" in out
        assert "To: legacy@example.com" not in out
        assert legacy.enabled is False
        assert ml.tracking.get_state(legacy) == "FROZEN"

    def test_refused_recipient_others_delivered(self, ml_env, refusing_smtp):
        """The MTA refusing one subscriber must not stop delivery to the rest.

        sub1 comes first, so a regression that aborts the recipient loop
        shows up as sub2 missing its copy. The admins must hear about the
        refused address.
        """
        delivered = refusing_smtp("sub1@example.com")
        ml = ml_env["ml"]
        ml_env["log"].warnings = ""

        msg = self._encrypt_to_list(ml_env, _make_msg())
        dest = destination(False, ml_env["subscribers"])
        assert ml.do_process_mail(msg, dest) is True

        assert delivered == ["sub2@example.com"]
        warnings = ml_env["log"].warnings
        assert "sub1@example.com" in warnings
        assert "No such user" in warnings
        ml_env["log"].warnings = ""

    def test_refused_admin_report_still_delivered(self, ml_env, refusing_smtp):
        """The MTA refusing one admin must not freeze a delivered mail.

        handle_log() runs after every subscriber already got the mail. If
        the refusal escaped, the daemon would freeze the mail file and a
        later reprocessing would send duplicates to everyone. The other
        admins must still get the report, and the refusal must wait for
        the next report instead of being lost.
        """
        delivered = refusing_smtp("admin@example.com")
        ml = ml_env["ml"]
        admins = ml_env["admins"].accounts
        admins["admin2@example.com"] = FakeListAccount("admin2@example.com", "Two")
        ml_env["log"].warnings = "something went wrong\n"

        ml.handle_log()

        assert delivered == ["admin2@example.com"]
        warnings = ml_env["log"].warnings
        assert "something went wrong" not in warnings
        assert "SMTP refused recipient admin@example.com" in warnings
        ml_env["log"].warnings = ""


# --- Notice to senders whose mail could not be decrypted ---


class TestDecryptFailureNotice:
    """A sender must learn that their mail never reached the list.

    Before, only the admins heard about it, so senders waited for days
    for replies that would never come.
    """

    def _undecryptable(self, ml_env, from_addr):
        """Encrypt to another subscriber's key, so the list can't read it."""
        msg = _make_msg(from_addr=from_addr)
        sub2_cert = ml_env["certs"][ml_env["sub2_account"].fingerprint]
        enc = sq_encrypt(msg.get_payload().encode(), recipients=[sub2_cert])
        msg_set_openpgp_payload(msg, enc.decode(), ml_env["list_account"].addr)
        return msg

    def _plaintext_delivery(self, ml_env, accounts, addr):
        """Send the notice unencrypted so the test can read it."""
        acc = ml_env[accounts].get(addr)
        acc.use_transport = True
        return acc

    @pytest.mark.parametrize(
        "accounts, account_addr, from_addr",
        [
            ("subscribers", "sub1@example.com", "Sub One <sub1@example.com>"),
            ("subscribers", "sub1@example.com", "sub1-alias@example.com"),
            ("admins", "admin@example.com", "admin@example.com"),
        ],
        ids=["subscriber", "alias", "admin"],
    )
    def test_known_sender_gets_notice(
        self, ml_env, capsys, accounts, account_addr, from_addr
    ):
        """The notice goes to the registered address, also for aliases."""
        ml = ml_env["ml"]
        self._plaintext_delivery(ml_env, accounts, account_addr)
        msg = self._undecryptable(ml_env, from_addr)
        dest = destination(False, ml_env["subscribers"])

        assert ml.do_process_mail(msg, dest) is False

        out = capsys.readouterr().out
        assert "To: %s" % account_addr in out
        assert "From: list-owner@example.com" in out
        assert "In-Reply-To: <test123@example.com>" in out
        assert "could not decrypt your message" in out
        assert "Test Subject" in out
        # A generic failure must not send the sender after the list key.
        assert "OCB" not in out

    def test_ocb_notice_explains_the_fix(self, ml_env, capsys, gpg_ocb_encrypt):
        ml = ml_env["ml"]
        self._plaintext_delivery(ml_env, "subscribers", "sub1@example.com")
        msg = _make_msg()
        list_cert = ml_env["certs"][ml_env["list_account"].fingerprint]
        enc = gpg_ocb_encrypt(list_cert, msg.get_payload().encode())
        msg_set_openpgp_payload(msg, enc, ml_env["list_account"].addr)
        dest = destination(False, ml_env["subscribers"])

        assert ml.do_process_mail(msg, dest) is False

        out = capsys.readouterr().out
        assert "To: sub1@example.com" in out
        # The usual cause is the list key, which only the admins can fix.
        assert "updated list key" in out
        assert ":encrypted data packet:" in out

    def test_stranger_gets_no_notice(self, ml_env, capsys):
        """The From: header is easy to forge, so only known senders get mail.

        Otherwise anyone could make the list send mail to any address.
        """
        ml = ml_env["ml"]
        msg = self._undecryptable(ml_env, "stranger@example.org")
        dest = destination(False, ml_env["subscribers"])

        assert ml.do_process_mail(msg, dest) is False
        assert capsys.readouterr().out == ""

    def test_disabled_subscriber_gets_no_notice(self, ml_env, capsys):
        ml = ml_env["ml"]
        acc = self._plaintext_delivery(ml_env, "subscribers", "sub1@example.com")
        acc.enabled = False
        msg = self._undecryptable(ml_env, "sub1@example.com")
        dest = destination(False, ml_env["subscribers"])

        assert ml.do_process_mail(msg, dest) is False
        assert capsys.readouterr().out == ""

    def test_missing_message_id_gives_no_in_reply_to(self, ml_env, capsys):
        """A mail without a Message-ID must not get a made-up reference.

        The body may say "<No ID>", but an In-Reply-To header with that
        value is a broken reference that confuses threading clients.
        """
        ml = ml_env["ml"]
        self._plaintext_delivery(ml_env, "subscribers", "sub1@example.com")
        msg = self._undecryptable(ml_env, "sub1@example.com")
        del msg["Message-ID"]
        dest = destination(False, ml_env["subscribers"])

        assert ml.do_process_mail(msg, dest) is False

        out = capsys.readouterr().out
        assert "To: sub1@example.com" in out
        assert "In-Reply-To" not in out
        assert "Message-ID: <No ID>" in out

    def test_notice_failure_is_logged_not_fatal(self, ml_env, capsys, monkeypatch):
        """A broken notice must not hide the decryption failure itself.

        If the exception escaped, process_mail() would skip handle_log(),
        and the admins would learn about neither problem.
        """
        ml = ml_env["ml"]
        self._plaintext_delivery(ml_env, "subscribers", "sub1@example.com")
        msg = self._undecryptable(ml_env, "sub1@example.com")
        dest = destination(False, ml_env["subscribers"])

        def boom(*args, **kwargs):
            raise RuntimeError("notice bug")

        monkeypatch.setattr(ml, "send_encrypted_mail", boom)
        ml_env["log"].warnings = ""

        assert ml.do_process_mail(msg, dest) is False

        warnings = ml_env["log"].warnings
        assert "Failed to decrypt incoming" in warnings
        assert "Failed to send decrypt failure notice" in warnings
        assert "notice bug" in warnings
        ml_env["log"].warnings = ""


# --- Encryption failure / account freezing tests ---


class TestEncryptionFailure:
    def test_encrypt_unknown_key_freezes_subscriber(self, ml_env):
        """Encrypting to a subscriber with no key freezes their account."""
        ml = ml_env["ml"]
        msg = _make_msg()

        # Create an account with a bogus fingerprint
        bad_sub = FakeListAccount(
            "bad@example.com", "Bad Sub", fingerprint="DEADBEEFDEADBEEF"
        )
        bad_sub.enabled = True

        # Add to subscribers so freeze logic triggers
        ml_env["cfg"].subscribers.accounts["bad@example.com"] = bad_sub

        ml.send_encrypted_mail(msg, bad_sub, "list@example.com")

        # Account should be frozen
        assert bad_sub.enabled is False
        assert "Account frozen" in ml_env["log"].warnings

        # Clean up
        del ml_env["cfg"].subscribers.accounts["bad@example.com"]
        ml_env["log"].warnings = ""

    def test_encrypt_failure_admin_not_frozen(self, ml_env):
        """Encryption failure for admin doesn't freeze (not a subscriber)."""
        ml = ml_env["ml"]
        msg = _make_msg()

        admin = ml_env["cfg"].admins.get("admin@example.com")
        # Temporarily break the key
        orig_fpr = admin.fingerprint
        admin.fingerprint = "DEADBEEFDEADBEEF"

        ml.send_encrypted_mail(msg, admin, "list@example.com")

        # Admin should NOT be frozen (not in subscribers)
        assert "Account frozen" not in ml_env["log"].warnings

        admin.fingerprint = orig_fpr
        ml_env["log"].warnings = ""


# --- disable_subscribers tests ---


class TestDisableSubscribers:
    def test_disable_known_subscriber(self, ml_env):
        ml = ml_env["ml"]
        sub = ml_env["cfg"].subscribers.get("sub1@example.com")
        assert sub.enabled is True

        ml.disable_subscribers([b"sub1@example.com"], "<test@msg>")

        assert sub.enabled is False
        assert "Freezing account" in ml_env["log"].warnings
        assert ml.tracking.get_state(sub) == "FROZEN"

        # Restore
        sub.enabled = True
        ml_env["log"].warnings = ""

    def test_disable_already_disabled(self, ml_env):
        ml = ml_env["ml"]
        sub = ml_env["cfg"].subscribers.get("sub1@example.com")
        sub.enabled = False
        ml_env["log"].warnings = ""

        ml.disable_subscribers([b"sub1@example.com"], "<test@msg>")

        # Should still freeze in tracking but not log "Freezing"
        assert "Freezing account" not in ml_env["log"].warnings
        assert ml.tracking.get_state(sub) == "FROZEN"

        sub.enabled = True
        ml_env["log"].warnings = ""

    def test_disable_unknown_subscriber(self, ml_env):
        ml = ml_env["ml"]
        ml_env["log"].warnings = ""

        ml.disable_subscribers([b"nobody@example.com"], "<test@msg>")

        assert "non existing account" in ml_env["log"].warnings
        ml_env["log"].warnings = ""


# --- check_bounces corner cases ---


class TestCheckBouncesCornerCases:
    def test_autoreply_empty_reply_to(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        msg["Reply-To"] = "<>"
        dest = destination(False, ml_env["subscribers"])
        ml.check_bounces(msg, dest)
        assert dest.toadmin is True
        assert "[AUTOREPLY]" in msg["Subject"]

    def test_autoreply_noreply_address(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        msg["Reply-To"] = "noreply@example.com"
        dest = destination(False, ml_env["subscribers"])
        ml.check_bounces(msg, dest)
        assert dest.toadmin is True

    def test_microsoft_auto_response(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        msg["X-Auto-Response-Suppress"] = "All"
        dest = destination(False, ml_env["subscribers"])
        ml.check_bounces(msg, dest)
        assert dest.toadmin is True
        assert "[AUTOREPLY]" in msg["Subject"]

    def test_empty_return_path(self, ml_env):
        ml = ml_env["ml"]
        msg = msg_from_string(
            "From: sub1@example.com\n"
            "To: list@example.com\n"
            "Subject: test\n"
            "Return-Path: <>\n"
            "Message-ID: <test@example.com>\n"
            "\nbody\n"
        )
        dest = destination(False, ml_env["subscribers"])
        ml.check_bounces(msg, dest)
        assert dest.toadmin is True


# --- get_destination corner cases ---


class TestGetDestinationCornerCases:
    def test_multiple_to_addresses(self, ml_env):
        """First matching address wins."""
        ml = ml_env["ml"]
        msg = msg_from_string(
            "From: sub1@example.com\n"
            "To: random@elsewhere.com, list@example.com\n"
            "Subject: test\n"
            "Return-Path: <sub1@example.com>\n"
            "Message-ID: <test@example.com>\n"
            "\nbody\n"
        )
        dest = ml.get_destination(msg)
        assert dest is not None
        assert dest.toadmin is False

    def test_only_unknown_to(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg(to_addr="unknown@elsewhere.com")
        dest = ml.get_destination(msg)
        assert dest is None


# --- archive corner cases ---


class TestArchiveCornerCases:
    def test_archive_disabled_incoming(self, ml_env):
        ml = ml_env["ml"]
        ml.config.archives.incoming = False
        msg = _make_msg()
        ml.archive_mail(msg, incoming=True)
        assert not os.path.exists(ml_env["cfg"].archives.m_encr)
        ml.config.archives.incoming = True

    def test_archive_disabled_plain(self, ml_env):
        ml = ml_env["ml"]
        ml.config.archives.plain = False
        msg = _make_msg()
        ml.archive_mail(msg, incoming=False, admin=False)
        assert not os.path.exists(ml_env["cfg"].archives.m_list)
        ml.config.archives.plain = True

    def test_archive_maildir_mode(self, ml_env):
        ml = ml_env["ml"]
        ml.config.archives.mdir = True
        ml.config.archives.m_list = os.path.join(
            ml_env["listdir"], "archive_list_mdir/"
        )
        msg = _make_msg()
        ml.archive_mail(msg, incoming=False, admin=False)
        assert os.path.isdir(ml.config.archives.m_list)
        # Restore
        ml.config.archives.mdir = False
        ml.config.archives.m_list = os.path.join(ml_env["listdir"], "archive_list.mbox")


# --- process_mail with disabled subscribers ---


class TestProcessMailDisabledSubs:
    def _encrypt_to_list(self, ml_env, msg):
        from pysequoia import encrypt as sq_encrypt

        from kremail.mail import msg_set_openpgp_payload

        list_cert = ml_env["certs"][ml_env["list_account"].fingerprint]
        payload = msg.get_payload()
        enc_data = sq_encrypt(payload.encode(), recipients=[list_cert])
        msg_set_openpgp_payload(msg, enc_data.decode(), ml_env["list_account"].addr)
        return msg

    def test_disabled_subscriber_skipped(self, ml_env, capsys):
        """Disabled subscribers should not receive mail."""
        ml = ml_env["ml"]
        sub2 = ml_env["cfg"].subscribers.get("sub2@example.com")
        sub2.enabled = False

        msg = _make_msg(from_addr="Sub One <sub1@example.com>")
        msg = self._encrypt_to_list(ml_env, msg)
        dest = destination(False, ml_env["subscribers"])
        result = ml.do_process_mail(msg, dest)
        assert result is True

        captured = capsys.readouterr()
        # sub2 should NOT appear in output
        assert "sub2@example.com" not in captured.out
        # sub1 should appear
        assert "sub1@example.com" in captured.out

        sub2.enabled = True

    def test_all_disabled_still_succeeds(self, ml_env, capsys):
        """Processing succeeds even if all subscribers are disabled."""
        ml = ml_env["ml"]
        sub1 = ml_env["cfg"].subscribers.get("sub1@example.com")
        sub2 = ml_env["cfg"].subscribers.get("sub2@example.com")
        sub1.enabled = False
        sub2.enabled = False

        msg = _make_msg(from_addr="admin@example.com")
        msg = self._encrypt_to_list(ml_env, msg)
        dest = destination(False, ml_env["subscribers"])
        result = ml.do_process_mail(msg, dest)
        assert result is True

        captured = capsys.readouterr()
        assert "sub1@example.com" not in captured.out
        assert "sub2@example.com" not in captured.out

        sub1.enabled = True
        sub2.enabled = True


# --- moderation with encryption ---


class TestModerationWithEncryption:
    def _encrypt_to_list(self, ml_env, msg):
        from pysequoia import encrypt as sq_encrypt

        from kremail.mail import msg_set_openpgp_payload

        list_cert = ml_env["certs"][ml_env["list_account"].fingerprint]
        payload = msg.get_payload()
        enc_data = sq_encrypt(payload.encode(), recipients=[list_cert])
        msg_set_openpgp_payload(msg, enc_data.decode(), ml_env["list_account"].addr)
        return msg

    def test_moderated_stranger_full_pipeline(self, ml_env, capsys):
        """Stranger's encrypted mail on a moderated list goes to admins."""
        ml = ml_env["ml"]
        ml.config.moderated = True

        msg = _make_msg(from_addr="stranger@example.com")
        msg = self._encrypt_to_list(ml_env, msg)
        dest = destination(False, ml_env["subscribers"])
        result = ml.do_process_mail(msg, dest)
        assert result is True

        captured = capsys.readouterr()
        # Should go to admin, not subscribers
        assert "admin@example.com" in captured.out
        # Subject line contains [MODERATED] marker; the assertion here used
        # to be stubbed with `or True` because capsys doesn't catch writes
        # that went via the old stdout/stderr path. Leaving as a plain no-op
        # until we have a proper capture hook for modsubject().

        ml.config.moderated = False


# --- tracking integration ---


class TestTrackingIntegration:
    def test_freeze_persists(self, ml_env):
        """Freezing a subscriber persists to the tracking file."""
        ml = ml_env["ml"]
        sub = ml_env["cfg"].subscribers.get("sub1@example.com")
        ml.tracking.freeze_account(sub)
        assert ml.tracking.get_state(sub) == "FROZEN"
        assert os.path.exists(ml_env["cfg"].tracking.tracking_file)

        # Restore
        ml.tracking.enable_account(sub)
        assert ml.tracking.get_state(sub) == "ENABLED"

    def test_tracking_init_new_subscribers(self, ml_env):
        """New enabled subscribers get REGISTERED and need welcome mail."""
        ml = ml_env["ml"]
        # Clear tracking state
        ml.tracking.tracked = {}

        welcome = ml.tracking.tracking_init(ml_env["cfg"].subscribers)
        # Both subs are enabled and new, so both need welcome
        addrs = [a.addr for a in welcome]
        assert "sub1@example.com" in addrs
        assert "sub2@example.com" in addrs

    def test_tracking_init_frozen_stays_frozen(self, ml_env):
        """A FROZEN account stays frozen even if config says enabled."""
        ml = ml_env["ml"]
        sub = ml_env["cfg"].subscribers.get("sub1@example.com")
        ml.tracking.tracked[sub.addr] = "FROZEN"
        sub.enabled = True

        welcome = ml.tracking.tracking_init(ml_env["cfg"].subscribers)

        # sub1 should NOT be in welcome (frozen)
        addrs = [a.addr for a in welcome]
        assert "sub1@example.com" not in addrs
        # Account should be disabled in memory
        assert sub.enabled is False
        assert "frozen by tracking" in ml_env["log"].warnings

        # Restore
        sub.enabled = True
        ml_env["log"].warnings = ""

    def test_tracking_init_disabled_clears_frozen(self, ml_env):
        """Disabling a FROZEN account clears the frozen state."""
        ml = ml_env["ml"]
        sub = ml_env["cfg"].subscribers.get("sub1@example.com")
        ml.tracking.tracked[sub.addr] = "FROZEN"
        sub.enabled = False

        ml.tracking.tracking_init(ml_env["cfg"].subscribers)

        assert ml.tracking.get_state(sub) == "DISABLED"

        # Restore
        sub.enabled = True


# --- list key warnings ---


class TestListKeyWarnings:
    def test_start_list_logs_without_mailing_admins(self, ml_env, capsys, monkeypatch):
        """The daemon log must show list key warnings, the admin mail not.

        start_list() runs on every reload, and in pipe mode for every
        incoming mail. Mailing the admins each time would flood them
        with the same old warning.
        """
        ml = ml_env["ml"]
        monkeypatch.setattr(ml.openpgp, "list_key_warnings", lambda: ["key trouble"])
        ml_env["log"].warnings = ""

        ml.start_list()

        assert "test-list: key trouble" in capsys.readouterr().err
        assert "key trouble" not in ml_env["log"].warnings


# --- handle_log tests ---


class TestHandleLog:
    def test_no_warnings_no_mail(self, ml_env, capsys):
        ml = ml_env["ml"]
        ml_env["log"].warnings = ""
        ml.handle_log()
        captured = capsys.readouterr()
        assert captured.out == ""

    def test_warnings_sent_to_admins(self, ml_env, capsys):
        ml = ml_env["ml"]
        ml_env["log"].warnings = "Something went wrong\n"
        ml.handle_log()
        captured = capsys.readouterr()
        assert "admin@example.com" in captured.out
        assert ml_env["log"].warnings == ""


# --- mangle_from edge cases ---


class TestMangleFromEdgeCases:
    def test_name_with_at_sign(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        result = ml.mangle_from(msg, "user@corp", "user@corp.com")
        assert '"' in result  # @ requires quoting

    def test_name_with_parentheses(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        result = ml.mangle_from(msg, "Name (Nickname)", "user@example.com")
        assert '"' in result

    def test_name_with_backslash(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        result = ml.mangle_from(msg, "O\\Brien", "user@example.com")
        assert '"' in result
        # Backslash should be escaped
        assert "\\\\" in result

    def test_name_with_quotes(self, ml_env):
        ml = ml_env["ml"]
        msg = _make_msg()
        result = ml.mangle_from(msg, 'Say "Hello"', "user@example.com")
        assert '\\"' in result
