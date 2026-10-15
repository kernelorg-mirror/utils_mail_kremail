# SPDX-License-Identifier: GPL-2.0-only
#
# Tests against live remail-test archive data.
# These tests use real encrypted messages from the remail-test list
# to validate that the sequoia and cryptography backends can handle
# production traffic.

import email
import email.policy
import os

import pytest
from pysequoia import Cert

from kremail.mail import (
    msg_from_string,
    msg_sanitize_incoming,
    sender_info,
)

REMAIL_TEST_DIR = os.path.expanduser("~/work/temp/remail/remail-test")
ENCR_DIR = os.path.join(REMAIL_TEST_DIR, "archive_encr", "new")
LIST_DIR = os.path.join(REMAIL_TEST_DIR, "archive_list", "new")
KEY_FILE = os.path.expanduser("~/work/temp/remail/remail-test.key")

# Skip all tests in this module if the live data isn't available
pytestmark = pytest.mark.skipif(
    not os.path.isdir(ENCR_DIR) or not os.path.isfile(KEY_FILE),
    reason="Live remail-test data not available",
)


def _load_messages(maildir_new):
    """Load all messages from a maildir/new directory."""
    msgs = []
    for fname in sorted(os.listdir(maildir_new)):
        path = os.path.join(maildir_new, fname)
        with open(path, "rb") as f:
            msg = email.message_from_binary_file(f, policy=email.policy.default)
        msgs.append((fname, msg))
    return msgs


@pytest.fixture(scope="module")
def list_key():
    """Load the remail-test list private key."""
    return Cert.from_file(KEY_FILE)


@pytest.fixture(scope="module")
def openpgp_backend(list_key):
    """Set up an OpenPGP backend with the list's private key."""
    from kremail.openpgp import openpgp_crypt

    class Cfg:
        keydir = "/nonexistent"
        private_keydir = "/nonexistent"
        sign = False
        armor = True

    class Account:
        addr = "remail-test@kernel.org"
        name = "Remail Test"
        fingerprint = list_key.fingerprint
        openpgp_plain = False
        strict_uid = True
        aliases = []

    gc = openpgp_crypt(Cfg(), Account(), checkkey=False)
    gc.certs = {list_key.fingerprint: list_key}
    return gc


@pytest.fixture(scope="module")
def encrypted_messages():
    """Load all encrypted messages from the archive."""
    return _load_messages(ENCR_DIR)


@pytest.fixture(scope="module")
def decrypted_messages():
    """Load all decrypted messages from the archive."""
    return _load_messages(LIST_DIR)


# --- Classify the encrypted messages ---


class TestMessageClassification:
    def test_have_messages(self, encrypted_messages):
        assert len(encrypted_messages) > 0

    def test_have_pgp_encrypted(self, encrypted_messages):
        pgp = [
            f
            for f, m in encrypted_messages
            if m.get_content_type() == "multipart/encrypted"
        ]
        assert len(pgp) > 0

    def test_have_inline_pgp(self, encrypted_messages):
        inline = [
            f for f, m in encrypted_messages if m.get_content_type() == "text/plain"
        ]
        assert len(inline) > 0

    def test_have_smime(self, encrypted_messages):
        smime = [
            f
            for f, m in encrypted_messages
            if m.get_content_type()
            in ("application/pkcs7-mime", "application/x-pkcs7-mime")
        ]
        assert len(smime) > 0

    def test_have_signed(self, encrypted_messages):
        signed = [
            f
            for f, m in encrypted_messages
            if m.get_content_type() == "multipart/signed"
        ]
        assert len(signed) > 0


# --- OpenPGP decryption tests ---


class TestOpenPGPDecryptLive:
    def _get_pgp_messages(self, encrypted_messages):
        return [
            (f, m)
            for f, m in encrypted_messages
            if m.get_content_type() == "multipart/encrypted"
        ]

    def test_decrypt_all_pgp_enveloped(self, openpgp_backend, encrypted_messages):
        """Try to decrypt all PGP/MIME enveloped messages."""
        pgp_msgs = self._get_pgp_messages(encrypted_messages)
        assert len(pgp_msgs) > 0

        succeeded = 0
        failed = []
        for fname, msg in pgp_msgs:
            try:
                sinfo = sender_info(msg)
                msg_sanitize_incoming(msg)
                result = openpgp_backend.decrypt(msg, sinfo)
                assert result is not None
                succeeded += 1
            except Exception as ex:
                failed.append((fname, str(ex)))

        print(f"\nPGP/MIME: {succeeded}/{len(pgp_msgs)} decrypted")
        for fname, err in failed:
            print(f"  FAILED: {fname}: {err}")

        # Allow a small number of failures for messages encrypted to
        # other keys (key rotation, misrouted messages, etc.)
        other_fail = [f for f, e in failed if "No key" not in e]
        assert len(other_fail) == 0, (
            f"{len(other_fail)} unexpected failures: {other_fail}"
        )

    def test_decrypt_inline_pgp(self, openpgp_backend, encrypted_messages):
        """Try to decrypt inline PGP text/plain messages."""
        inline_msgs = [
            (f, m)
            for f, m in encrypted_messages
            if m.get_content_type() == "text/plain"
        ]
        assert len(inline_msgs) > 0

        succeeded = 0
        skipped = 0
        failed = []
        for fname, msg in inline_msgs:
            try:
                sinfo = sender_info(msg)
                msg_sanitize_incoming(msg)
                result = openpgp_backend.decrypt(msg, sinfo)
                assert result is not None
                # Check if it was actually encrypted (some might be plain)
                if sinfo.info:
                    succeeded += 1
                else:
                    skipped += 1
            except Exception as ex:
                failed.append((fname, str(ex)))

        print(
            f"\nInline PGP: {succeeded} decrypted, "
            f"{skipped} unencrypted, {len(failed)} failed"
        )
        for fname, err in failed:
            print(f"  FAILED: {fname}: {err}")

        assert len(failed) == 0, f"{len(failed)} messages failed"

    def test_passthrough_non_pgp(self, openpgp_backend, encrypted_messages):
        """Non-PGP messages should pass through without error."""
        non_pgp = [
            (f, m)
            for f, m in encrypted_messages
            if m.get_content_type()
            not in (
                "multipart/encrypted",
                "text/plain",
                "application/pkcs7-mime",
                "application/x-pkcs7-mime",
            )
        ]
        if not non_pgp:
            pytest.skip("No non-PGP messages in archive")

        failed = []
        for fname, msg in non_pgp:
            try:
                sinfo = sender_info(msg)
                result = openpgp_backend.decrypt(msg, sinfo)
                assert result is not None
            except Exception as ex:
                failed.append((fname, str(ex)))

        print(f"\nPassthrough: {len(non_pgp) - len(failed)}/{len(non_pgp)}")
        for fname, err in failed:
            print(f"  FAILED: {fname}: {err}")

        assert len(failed) == 0


# --- Decrypted archive consistency ---


class TestDecryptedArchive:
    def test_have_decrypted_messages(self, decrypted_messages):
        assert len(decrypted_messages) > 0

    def test_decrypted_messages_have_bodies(self, decrypted_messages):
        """All decrypted messages should have some content."""
        empty = []
        for fname, msg in decrypted_messages:
            payload = msg.get_payload(decode=True)
            if payload is None:
                payload = msg.get_payload()
            if not payload:
                empty.append(fname)

        assert len(empty) == 0, f"{len(empty)} messages have no body"

    def test_decrypted_messages_have_headers(self, decrypted_messages):
        """All decrypted messages should have From and Subject."""
        missing = []
        for fname, msg in decrypted_messages:
            if not msg.get("From") or not msg.get("Subject"):
                missing.append(fname)

        assert len(missing) == 0, f"{len(missing)} messages missing headers"


# --- Round-trip test: encrypt with OpenPGP, decrypt with OpenPGP ---


class TestOpenPGPRoundTrip:
    def test_roundtrip_decrypted_messages(
        self, openpgp_backend, decrypted_messages, list_key
    ):
        """Take decrypted messages, encrypt them, decrypt them back."""
        # Test a sample to keep it fast
        sample = decrypted_messages[:10]
        assert len(sample) > 0

        from pysequoia import encrypt as sq_encrypt

        from kremail.mail import msg_set_openpgp_payload

        succeeded = 0
        failed = []
        for fname, msg in sample:
            try:
                # Get the plaintext payload
                payload = msg.get_payload(decode=True)
                if payload is None:
                    payload = str(msg.get_payload()).encode()

                # Encrypt to the list key
                enc_data = sq_encrypt(payload, recipients=[list_key])

                # Build a new message with the encrypted payload
                enc_msg = msg_from_string(msg.as_string())
                msg_set_openpgp_payload(
                    enc_msg, enc_data.decode(), "remail-test@kernel.org"
                )

                # Decrypt it back
                sinfo = sender_info(enc_msg)
                result = openpgp_backend.decrypt(enc_msg, sinfo)
                assert result is not None

                # Verify content survived
                result_body = result.get_payload(decode=True)
                if result_body is None:
                    result_body = str(result.get_payload()).encode()
                assert len(result_body) > 0

                succeeded += 1
            except Exception as ex:
                failed.append((fname, str(ex)))

        print(f"\nRound-trip: {succeeded}/{len(sample)}")
        for fname, err in failed:
            print(f"  FAILED: {fname}: {err}")

        assert len(failed) == 0, f"{len(failed)} round-trips failed"
