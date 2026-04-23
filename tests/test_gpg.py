# SPDX-License-Identifier: GPL-2.0-only

import os
import pytest
import gnupg

from kremail.mail import msg_from_string, sender_info
from kremail.gpg import (
    KremailGPGException,
    KremailGPGKeyException,
    gpg_crypt,
    gpg_sender_info,
)


def _setup_gpg_key(gpg_home, email, name, expired=False):
    """Generate a GPG key pair in the given homedir and return the fingerprint."""
    gpg = gnupg.GPG(gnupghome=gpg_home)
    gpg.encoding = 'utf-8'

    params = gpg.gen_key_input(
        key_type='RSA',
        key_length=2048,
        name_real=name,
        name_email=email,
        no_protection=True,
    )
    if expired:
        params = gpg.gen_key_input(
            key_type='RSA',
            key_length=2048,
            name_real=name,
            name_email=email,
            no_protection=True,
            expire_date='1',  # 1 day
        )
    key = gpg.gen_key(params)
    return str(key)


class FakeGpgConfig:
    def __init__(self, home, keyring):
        self.home = home
        self.gpgbinary = 'gpg'
        self.keyring = keyring
        self.always_trust = True
        self.sign = True
        self.armor = True
        self.pgp_backend = 'gnupg'


class FakeAccount:
    def __init__(self, addr, name='Test User', fingerprint=None,
                 gpg_plain=False, strict_uid=True, aliases=None):
        self.addr = addr
        self.name = name
        self.fingerprint = fingerprint
        self.gpg_plain = gpg_plain
        self.strict_uid = strict_uid
        self.aliases = aliases or []


@pytest.fixture
def gpg_env(tmp_path):
    """Set up a complete gnupg test environment with keys."""
    gpg_home = str(tmp_path / 'gnupg')
    os.makedirs(gpg_home, mode=0o700)

    list_addr = 'list@example.com'
    sub_addr = 'subscriber@example.com'

    list_fpr = _setup_gpg_key(gpg_home, list_addr, 'Test List')
    sub_fpr = _setup_gpg_key(gpg_home, sub_addr, 'Test Subscriber')

    keyring = os.path.join(gpg_home, 'pubring.kbx')
    cfg = FakeGpgConfig(gpg_home, keyring)

    list_account = FakeAccount(list_addr, 'Test List', fingerprint=list_fpr)
    sub_account = FakeAccount(sub_addr, 'Test Subscriber', fingerprint=sub_fpr)

    return {
        'cfg': cfg,
        'gpg_home': gpg_home,
        'list_account': list_account,
        'sub_account': sub_account,
        'list_fpr': list_fpr,
        'sub_fpr': sub_fpr,
    }


# --- sender_info tests ---

class TestGpgSenderInfo:
    def test_with_result(self, gpg_env):
        gpg = gnupg.GPG(gnupghome=gpg_env['gpg_home'])
        # Create a mock result-like object
        class FakeResult:
            signature_id = 'abc123'
            username = 'Test List <list@example.com>'
            key_id = 'DEADBEEF'
            fingerprint = gpg_env['list_fpr']
        info = gpg_sender_info(gpg, FakeResult())
        assert 'GPG' in info.get_info()
        assert 'list@example.com' in info.get_info()

    def test_without_signature(self, gpg_env):
        gpg = gnupg.GPG(gnupghome=gpg_env['gpg_home'])
        class FakeResult:
            signature_id = None
            username = None
            key_id = None
            fingerprint = None
        info = gpg_sender_info(gpg, FakeResult())
        assert 'No further information' in info.get_info()

    def test_get_file(self, gpg_env):
        gpg = gnupg.GPG(gnupghome=gpg_env['gpg_home'])
        class FakeResult:
            signature_id = 'abc123'
            username = 'Test List <list@example.com>'
            key_id = 'DEADBEEF'
            fingerprint = gpg_env['list_fpr']
        info = gpg_sender_info(gpg, FakeResult())
        fname, data, maintype, subtype = info.get_file()
        assert fname == 'list@example.com.gpg'
        assert 'PGP PUBLIC KEY' in data

    def test_get_file_no_fingerprint(self, gpg_env):
        gpg = gnupg.GPG(gnupghome=gpg_env['gpg_home'])
        class FakeResult:
            signature_id = None
            username = None
            key_id = None
            fingerprint = None
        info = gpg_sender_info(gpg, FakeResult())
        fname, data, maintype, subtype = info.get_file()
        assert fname is None


# --- Init and key checking tests ---

class TestInit:
    def test_init_valid(self, gpg_env):
        gc = gpg_crypt(gpg_env['cfg'], gpg_env['list_account'])
        assert len(gc.keys) > 0

    def test_init_missing_key(self, gpg_env):
        bad_account = FakeAccount('nobody@example.com',
                                  fingerprint='DEADBEEFDEADBEEF')
        with pytest.raises(KremailGPGKeyException, match='No public key'):
            gpg_crypt(gpg_env['cfg'], bad_account)

    def test_init_checkkey_false(self, gpg_env):
        bad_account = FakeAccount('nobody@example.com',
                                  fingerprint='DEADBEEF')
        gc = gpg_crypt(gpg_env['cfg'], bad_account, checkkey=False)
        assert gc.account.addr == 'nobody@example.com'


class TestCheckKey:
    def test_valid_key(self, gpg_env):
        gc = gpg_crypt(gpg_env['cfg'], gpg_env['list_account'],
                       checkkey=False)
        gc.check_key(gpg_env['sub_account'])

    def test_missing_key(self, gpg_env):
        gc = gpg_crypt(gpg_env['cfg'], gpg_env['list_account'],
                       checkkey=False)
        bad_account = FakeAccount('nobody@example.com',
                                  fingerprint='DEADBEEFDEADBEEF')
        with pytest.raises(KremailGPGKeyException, match='No public key'):
            gc.check_key(bad_account)

    def test_wrong_uid_strict(self, gpg_env):
        gc = gpg_crypt(gpg_env['cfg'], gpg_env['list_account'],
                       checkkey=False)
        wrong_account = FakeAccount('wrong@example.com',
                                    fingerprint=gpg_env['sub_fpr'])
        with pytest.raises(KremailGPGKeyException, match='not in GPG key'):
            gc.check_key(wrong_account)

    def test_wrong_uid_non_strict(self, gpg_env, capsys):
        gc = gpg_crypt(gpg_env['cfg'], gpg_env['list_account'],
                       checkkey=False)
        wrong_account = FakeAccount('wrong@example.com',
                                    fingerprint=gpg_env['sub_fpr'],
                                    strict_uid=False)
        gc.check_key(wrong_account)
        captured = capsys.readouterr()
        assert 'strict_uid is off' in captured.out


# --- Encrypt/decrypt round-trip tests ---

class TestEncryptDecrypt:
    def _make_msg(self):
        return msg_from_string(
            'From: sender@example.com\n'
            'To: list@example.com\n'
            'Subject: Test message\n'
            'Content-Type: text/plain\n'
            'Message-ID: <test@example.com>\n'
            '\n'
            'Hello, this is a test message.\n'
        )

    def test_encrypt_decrypt_roundtrip(self, gpg_env):
        cfg_nosign = FakeGpgConfig(gpg_env['gpg_home'],
                                   gpg_env['cfg'].keyring)
        cfg_nosign.sign = False

        encryptor = gpg_crypt(cfg_nosign, gpg_env['list_account'])
        msg = self._make_msg()
        encryptor.encrypt(msg, gpg_env['sub_account'])

        ct = msg.get_content_type()
        assert ct == 'multipart/encrypted'

        decryptor = gpg_crypt(cfg_nosign, gpg_env['sub_account'])
        sinfo = sender_info(msg)
        result = decryptor.decrypt(msg, sinfo)
        assert result is not None

        body = result.get_payload(decode=True)
        if body is None:
            body = result.get_payload()
        assert 'Hello, this is a test message' in str(body)

    def test_encrypt_sign_decrypt_roundtrip(self, gpg_env):
        encryptor = gpg_crypt(gpg_env['cfg'], gpg_env['list_account'])
        msg = self._make_msg()
        encryptor.encrypt(msg, gpg_env['sub_account'])

        assert msg.get_content_type() == 'multipart/encrypted'

        decryptor = gpg_crypt(gpg_env['cfg'], gpg_env['sub_account'])
        sinfo = sender_info(msg)
        result = decryptor.decrypt(msg, sinfo)
        assert result is not None
        assert sinfo.info is not None

    def test_encrypt_inline_decrypt_roundtrip(self, gpg_env):
        cfg_nosign = FakeGpgConfig(gpg_env['gpg_home'],
                                   gpg_env['cfg'].keyring)
        cfg_nosign.sign = False

        sub_account = FakeAccount(
            gpg_env['sub_account'].addr,
            fingerprint=gpg_env['sub_fpr'],
            gpg_plain=True)

        encryptor = gpg_crypt(cfg_nosign, gpg_env['list_account'])
        msg = self._make_msg()
        encryptor.encrypt(msg, sub_account)

        decryptor = gpg_crypt(cfg_nosign, gpg_env['sub_account'])
        sinfo = sender_info(msg)
        result = decryptor.decrypt(msg, sinfo)
        assert result is not None

    def test_decrypt_plain_non_pgp(self, gpg_env):
        """Decrypting a plain text non-PGP message should return it as-is."""
        cfg_nosign = FakeGpgConfig(gpg_env['gpg_home'],
                                   gpg_env['cfg'].keyring)
        cfg_nosign.sign = False
        decryptor = gpg_crypt(cfg_nosign, gpg_env['list_account'])
        msg = self._make_msg()
        sinfo = sender_info(msg)
        result = decryptor.decrypt(msg, sinfo)
        body = result.get_payload(decode=True)
        assert b'Hello, this is a test message' in body
