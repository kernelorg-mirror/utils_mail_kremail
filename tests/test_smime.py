# SPDX-License-Identifier: GPL-2.0-only

import datetime
import os

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from kremail.mail import msg_from_string, sender_info
from kremail.smime import (
    KremailSmimeException,
    _get_email_from_cert,
    _load_cert,
    _load_private_key,
    smime_crypt,
    smime_sender_info,
)


def _generate_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _generate_cert(key, email, cn=None, not_before=None, not_after=None):
    if cn is None:
        cn = email
    if not_before is None:
        not_before = datetime.datetime.now(datetime.timezone.utc)
    if not_after is None:
        not_after = not_before + datetime.timedelta(days=365)

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
            x509.NameAttribute(NameOID.EMAIL_ADDRESS, email),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )
    return cert


def _write_key(path, key):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )


def _write_cert(path, cert):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


class FakeSmimeConfig:
    def __init__(self, global_certs, list_certs, sign=True, verify=True):
        self.global_certs = global_certs
        self.list_certs = list_certs
        self.sign = sign
        self.verify = verify
        self.enabled = True


class FakeAccount:
    def __init__(self, addr, name="Test User"):
        self.addr = addr
        self.name = name


@pytest.fixture
def smime_env(tmp_path):
    """Set up a complete S/MIME test environment with keys and certs."""
    list_addr = "list@example.com"
    subscriber_addr = "subscriber@example.com"

    global_certs = str(tmp_path / "global_certs")
    list_certs = str(tmp_path / "list_certs")
    os.makedirs(global_certs)
    os.makedirs(list_certs)

    # Generate list account key and cert
    list_key = _generate_key()
    list_cert = _generate_cert(list_key, list_addr, cn="Test List")
    _write_key(os.path.join(global_certs, list_addr + ".key"), list_key)
    _write_cert(os.path.join(list_certs, list_addr + ".crt"), list_cert)

    # Generate subscriber key and cert
    sub_key = _generate_key()
    sub_cert = _generate_cert(sub_key, subscriber_addr, cn="Test Subscriber")
    _write_key(os.path.join(global_certs, subscriber_addr + ".key"), sub_key)
    _write_cert(os.path.join(list_certs, subscriber_addr + ".crt"), sub_cert)

    cfg = FakeSmimeConfig(global_certs, list_certs)
    list_account = FakeAccount(list_addr, "Test List")
    sub_account = FakeAccount(subscriber_addr, "Test Subscriber")

    return {
        "cfg": cfg,
        "list_account": list_account,
        "sub_account": sub_account,
        "list_key": list_key,
        "list_cert": list_cert,
        "sub_key": sub_key,
        "sub_cert": sub_cert,
        "global_certs": global_certs,
        "list_certs": list_certs,
    }


# --- smime_sender_info tests ---


class TestSmimeSenderInfo:
    def test_with_cert(self, smime_env):
        info = smime_sender_info(smime_env["list_cert"])
        assert "S/MIME" in info.get_info()
        assert "list@example.com" in info.get_info()

    def test_without_cert(self):
        info = smime_sender_info(None)
        assert info.subject is None
        assert info.pem is None
        assert "No further information" in info.get_info()

    def test_get_file_with_cert(self, smime_env):
        info = smime_sender_info(smime_env["list_cert"])
        fname, data, maintype, subtype = info.get_file()
        assert fname.endswith(".crt")
        assert "list@example.com" in fname
        assert data is not None
        assert "BEGIN CERTIFICATE" in data

    def test_get_file_without_cert(self):
        info = smime_sender_info(None)
        fname, data, maintype, subtype = info.get_file()
        assert fname is None
        assert data is None


# --- Helper function tests ---


class TestHelpers:
    def test_load_cert(self, smime_env):
        path = os.path.join(smime_env["list_certs"], "list@example.com.crt")
        cert = _load_cert(path)
        assert isinstance(cert, x509.Certificate)

    def test_load_private_key(self, smime_env):
        path = os.path.join(smime_env["global_certs"], "list@example.com.key")
        key = _load_private_key(path)
        assert isinstance(key, rsa.RSAPrivateKey)

    def test_get_email_from_cert(self, smime_env):
        email = _get_email_from_cert(smime_env["list_cert"])
        assert email == "list@example.com"

    def test_get_email_from_cert_no_email(self):
        key = _generate_key()
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, "No Email Cert"),
            ]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
            .not_valid_after(
                datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(days=365)
            )
            .sign(key, hashes.SHA256())
        )
        assert _get_email_from_cert(cert) is None


# --- check_cert tests ---


class TestCheckCert:
    def test_valid_cert(self, smime_env):
        sc = smime_crypt(smime_env["cfg"], smime_env["list_account"], checkkey=False)
        # Should not raise
        sc.check_cert(smime_env["sub_account"])

    def test_expired_cert(self, smime_env):
        addr = "expired@example.com"
        key = _generate_key()
        past = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(
            days=30
        )
        cert = _generate_cert(
            key, addr, not_before=past, not_after=past + datetime.timedelta(days=1)
        )
        _write_cert(os.path.join(smime_env["list_certs"], addr + ".crt"), cert)

        sc = smime_crypt(smime_env["cfg"], smime_env["list_account"], checkkey=False)
        with pytest.raises(KremailSmimeException, match="expired"):
            sc.check_cert(FakeAccount(addr))

    def test_not_yet_valid_cert(self, smime_env):
        addr = "future@example.com"
        key = _generate_key()
        future = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
            days=30
        )
        cert = _generate_cert(
            key,
            addr,
            not_before=future,
            not_after=future + datetime.timedelta(days=365),
        )
        _write_cert(os.path.join(smime_env["list_certs"], addr + ".crt"), cert)

        sc = smime_crypt(smime_env["cfg"], smime_env["list_account"], checkkey=False)
        with pytest.raises(KremailSmimeException, match="not yet valid"):
            sc.check_cert(FakeAccount(addr))

    def test_wrong_email_cert(self, smime_env):
        addr = "wrong@example.com"
        key = _generate_key()
        # Cert has a different email than the account
        cert = _generate_cert(key, "other@example.com")
        _write_cert(os.path.join(smime_env["list_certs"], addr + ".crt"), cert)

        sc = smime_crypt(smime_env["cfg"], smime_env["list_account"], checkkey=False)
        with pytest.raises(KremailSmimeException, match="not matching"):
            sc.check_cert(FakeAccount(addr))

    def test_missing_cert(self, smime_env):
        sc = smime_crypt(smime_env["cfg"], smime_env["list_account"], checkkey=False)
        with pytest.raises(KremailSmimeException, match="not loadable"):
            sc.check_cert(FakeAccount("nonexistent@example.com"))


# --- Init tests ---


class TestSmimeCryptInit:
    def test_init_with_valid_key(self, smime_env):
        sc = smime_crypt(smime_env["cfg"], smime_env["list_account"])
        assert sc._private_key is not None
        assert sc._certificate is not None

    def test_init_with_missing_key(self, smime_env):
        bad_account = FakeAccount("nobody@example.com")
        with pytest.raises(KremailSmimeException, match="not loadable"):
            smime_crypt(smime_env["cfg"], bad_account)

    def test_init_checkkey_false(self, smime_env):
        bad_account = FakeAccount("nobody@example.com")
        # Should not raise when checkkey=False
        sc = smime_crypt(smime_env["cfg"], bad_account, checkkey=False)
        assert sc.account.addr == "nobody@example.com"


# --- Encrypt/decrypt round-trip tests ---


class TestEncryptDecrypt:
    def _make_msg(self):
        return msg_from_string(
            "From: sender@example.com\n"
            "To: list@example.com\n"
            "Subject: Test message\n"
            "Content-Type: text/plain\n"
            "Message-ID: <test@example.com>\n"
            "\n"
            "Hello, this is a test message.\n"
        )

    def test_encrypt_decrypt_roundtrip(self, smime_env):
        cfg_nosign = FakeSmimeConfig(
            smime_env["global_certs"], smime_env["list_certs"], sign=False
        )

        # Encrypt as the list account to the subscriber
        encryptor = smime_crypt(cfg_nosign, smime_env["list_account"])
        msg = self._make_msg()
        encryptor.encrypt(msg, smime_env["sub_account"])

        # Verify the message is now encrypted
        ct = msg.get_content_type()
        assert ct == "application/pkcs7-mime", "Expected pkcs7-mime, got %s" % ct

        # Decrypt as the subscriber
        cfg_sub = FakeSmimeConfig(
            smime_env["global_certs"], smime_env["list_certs"], sign=False
        )
        decryptor = smime_crypt(cfg_sub, smime_env["sub_account"])
        sinfo = sender_info(msg)
        result = decryptor.decrypt(msg, sinfo)

        assert result is not None
        body = result.get_payload(decode=True)
        if body is None:
            body = result.get_payload()
        assert "Hello, this is a test message" in str(body)

    def test_encrypt_sign_decrypt_roundtrip(self, smime_env):
        cfg_sign = FakeSmimeConfig(
            smime_env["global_certs"], smime_env["list_certs"], sign=True
        )

        # Encrypt+sign as the list account to the subscriber
        encryptor = smime_crypt(cfg_sign, smime_env["list_account"])
        msg = self._make_msg()
        encryptor.encrypt(msg, smime_env["sub_account"])

        ct = msg.get_content_type()
        assert ct == "application/pkcs7-mime"

        # Decrypt as the subscriber
        cfg_sub = FakeSmimeConfig(
            smime_env["global_certs"], smime_env["list_certs"], sign=False
        )
        decryptor = smime_crypt(cfg_sub, smime_env["sub_account"])
        sinfo = sender_info(msg)
        result = decryptor.decrypt(msg, sinfo)

        assert result is not None

    def test_encrypt_to_missing_cert(self, smime_env):
        cfg = FakeSmimeConfig(
            smime_env["global_certs"], smime_env["list_certs"], sign=False
        )
        encryptor = smime_crypt(cfg, smime_env["list_account"])
        msg = self._make_msg()
        with pytest.raises(KremailSmimeException, match="Error when encrypting"):
            encryptor.encrypt(msg, FakeAccount("nobody@example.com"))

    def test_decrypt_non_smime_returns_none(self, smime_env):
        cfg = FakeSmimeConfig(
            smime_env["global_certs"], smime_env["list_certs"], sign=False
        )
        decryptor = smime_crypt(cfg, smime_env["list_account"])
        msg = self._make_msg()
        sinfo = sender_info(msg)
        result = decryptor.decrypt(msg, sinfo)
        assert result is None


# --- Content type detection tests ---


class TestContentTypeDetection:
    def _make_sc(self, smime_env):
        return smime_crypt(smime_env["cfg"], smime_env["list_account"], checkkey=False)

    def test_is_multipart_signed_pkcs7(self, smime_env):
        sc = self._make_sc(smime_env)
        msg = msg_from_string(
            "Content-Type: multipart/signed; "
            'protocol="application/pkcs7-signature"; boundary="bound"\n\n'
            "--bound\nContent-Type: text/plain\n\ntest\n"
            "--bound\nContent-Type: application/pkcs7-signature\n\nsig\n"
            "--bound--\n"
        )
        assert sc.smime_is_multipart_signed(msg) is True

    def test_is_multipart_signed_x_pkcs7(self, smime_env):
        sc = self._make_sc(smime_env)
        msg = msg_from_string(
            "Content-Type: multipart/signed; "
            'protocol="application/x-pkcs7-signature"; boundary="bound"\n\n'
            "--bound\nContent-Type: text/plain\n\ntest\n"
            "--bound\nContent-Type: application/x-pkcs7-signature\n\nsig\n"
            "--bound--\n"
        )
        assert sc.smime_is_multipart_signed(msg) is True

    def test_is_not_multipart_signed(self, smime_env):
        sc = self._make_sc(smime_env)
        msg = msg_from_string("Content-Type: text/plain\n\ntest")
        assert sc.smime_is_multipart_signed(msg) is False

    def test_must_verify_signed_data(self, smime_env):
        sc = self._make_sc(smime_env)
        msg = msg_from_string(
            "Content-Type: application/pkcs7-mime; smime-type=signed-data\n\ndata"
        )
        assert sc.smime_must_verify(msg) is True

    def test_must_verify_x_pkcs7_signed_data(self, smime_env):
        sc = self._make_sc(smime_env)
        msg = msg_from_string(
            "Content-Type: application/x-pkcs7-mime; smime-type=signed-data\n\ndata"
        )
        assert sc.smime_must_verify(msg) is True

    def test_must_verify_plain_text(self, smime_env):
        sc = self._make_sc(smime_env)
        msg = msg_from_string("Content-Type: text/plain\n\ntest")
        assert sc.smime_must_verify(msg) is False

    def test_must_verify_enveloped_not_signed(self, smime_env):
        sc = self._make_sc(smime_env)
        msg = msg_from_string(
            "Content-Type: application/pkcs7-mime; smime-type=enveloped-data\n\n"
        )
        assert sc.smime_must_verify(msg) is False
