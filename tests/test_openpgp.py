# SPDX-License-Identifier: GPL-2.0-only

import datetime
import os

import pytest
from pysequoia import Cert, encrypt
from pysequoia import packet as pgp_packet

from kremail.config import account_config
from kremail.mail import msg_from_string, msg_set_openpgp_payload, sender_info
from kremail.openpgp import (
    KremailOpenPGPException,
    KremailOpenPGPKeyException,
    KremailOpenPGPLibrePGPException,
    _advertises_aead,
    _load_certs_from_dir,
    openpgp_crypt,
    openpgp_sender_info,
)


def _generate_cert(user_id):
    return Cert.generate(user_id=user_id)


def _strip_subkeys(cert):
    """Return a cert reconstructed without any subkey packets.

    Modern pysequoia won't emit SHA-1 binding signatures, so we can't
    construct the "only encryption subkey is SHA-1-bound" case
    directly. Stripping subkeys entirely produces the same observable
    failure mode -- pysequoia.encrypt() raises "No suitable encryption
    subkey" -- which is what the probe is meant to catch.
    """
    pile = pgp_packet.PacketPile.from_bytes(bytes(cert))
    kept = []
    in_subkey = False
    for p in pile:
        if p.tag in (pgp_packet.Tag.PublicSubkey, pgp_packet.Tag.SecretSubkey):
            in_subkey = True
            continue
        if p.tag in (
            pgp_packet.Tag.PublicKey,
            pgp_packet.Tag.SecretKey,
            pgp_packet.Tag.UserID,
            pgp_packet.Tag.UserAttribute,
        ):
            in_subkey = False
            kept.append(p)
            continue
        if p.tag == pgp_packet.Tag.Signature and in_subkey:
            continue
        kept.append(p)
    return Cert.from_packets(kept)


def _write_cert_public(keydir, cert):
    """Write public key to keydir for _load_certs_from_dir tests."""
    os.makedirs(keydir, exist_ok=True)
    path = os.path.join(keydir, cert.fingerprint + ".asc")
    with open(path, "w") as f:
        f.write(str(cert))
    return path


def _make_openpgp_crypt(cfg, account, certs, checkkey=True):
    """Create a openpgp_crypt instance with pre-loaded in-memory certs.

    pysequoia doesn't round-trip secret key material through
    serialization, so we inject the in-memory Cert objects (which
    retain secrets) directly.
    """
    gc = openpgp_crypt(cfg, account, checkkey=False)
    gc.certs = certs
    if checkkey:
        gc._check_key(gc.certs, account)
        gc._check_key(gc.certs, account, private=True)
    return gc


class FakeOpenPGPConfig:
    def __init__(self, keydir, sign=True, private_keydir=None):
        self.keydir = keydir
        # Default to a non-existent path so _load_certs_from_dir is a no-op.
        self.private_keydir = private_keydir or os.path.join(keydir, "_no_private")
        self.sign = sign
        self.armor = True


class FakeAccount:
    def __init__(
        self,
        addr,
        name="Test User",
        fingerprint=None,
        openpgp_plain=False,
        strict_uid=True,
        aliases=None,
    ):
        self.addr = addr
        self.name = name
        self.fingerprint = fingerprint
        self.openpgp_plain = openpgp_plain
        self.strict_uid = strict_uid
        self.aliases = aliases or []


@pytest.fixture
def sequoia_env(tmp_path):
    """Set up a complete sequoia test environment with keys.

    Certs are kept in memory (where they retain secret key material)
    and injected directly, since pysequoia does not round-trip secret
    keys through serialization.
    """
    list_addr = "list@example.com"
    sub_addr = "subscriber@example.com"

    keydir = str(tmp_path / "pgpkeys")
    os.makedirs(keydir)

    # Generate keys in memory (retains secret material)
    list_cert = _generate_cert("Test List <list@example.com>")
    sub_cert = _generate_cert("Test Subscriber <subscriber@example.com>")

    # Write public keys to disk for _load_certs_from_dir tests
    _write_cert_public(keydir, list_cert)
    _write_cert_public(keydir, sub_cert)

    # Pre-build certs dict with secret-bearing certs
    certs = {
        list_cert.fingerprint: list_cert,
        sub_cert.fingerprint: sub_cert,
    }

    cfg = FakeOpenPGPConfig(keydir)
    list_account = FakeAccount(
        list_addr, "Test List", fingerprint=list_cert.fingerprint
    )
    sub_account = FakeAccount(
        sub_addr, "Test Subscriber", fingerprint=sub_cert.fingerprint
    )

    return {
        "cfg": cfg,
        "keydir": keydir,
        "certs": certs,
        "list_account": list_account,
        "sub_account": sub_account,
        "list_cert": list_cert,
        "sub_cert": sub_cert,
    }


# --- Helper tests ---


class TestLoadCerts:
    def test_load_from_dir(self, sequoia_env):
        certs = _load_certs_from_dir(sequoia_env["keydir"])
        assert len(certs) == 2
        assert sequoia_env["list_cert"].fingerprint in certs
        assert sequoia_env["sub_cert"].fingerprint in certs

    def test_load_from_empty_dir(self, tmp_path):
        certs = _load_certs_from_dir(str(tmp_path))
        assert len(certs) == 0

    def test_load_from_nonexistent_dir(self):
        certs = _load_certs_from_dir("/nonexistent/path")
        assert len(certs) == 0

    def test_load_concatenated_private_then_public(self, tmp_path):
        """
        A single .asc file may concatenate the transferable secret key
        followed by the matching public key. Cert.split_file then yields
        two Cert objects sharing the same fingerprint -- the first with
        secret keys, the second without. _load_certs_from_dir must keep
        the secret-bearing copy regardless of order, otherwise the list
        silently fails at runtime with "No private key found".
        """
        keydir = str(tmp_path / "pgpkeys")
        os.makedirs(keydir)
        cert = _generate_cert("Concat <concat@example.com>")
        path = os.path.join(keydir, cert.fingerprint + ".asc")
        with open(path, "w") as f:
            f.write(str(cert.secrets))
            f.write(str(cert))

        certs = _load_certs_from_dir(keydir)
        assert cert.fingerprint in certs
        assert certs[cert.fingerprint].has_secret_keys

    def test_load_concatenated_public_then_private(self, tmp_path):
        """
        Same as above with the blocks reversed. The previous last-wins
        behaviour happened to work for this ordering, but the fix should
        still keep the secret-bearing copy without depending on luck.
        """
        keydir = str(tmp_path / "pgpkeys")
        os.makedirs(keydir)
        cert = _generate_cert("Concat <concat@example.com>")
        path = os.path.join(keydir, cert.fingerprint + ".asc")
        with open(path, "w") as f:
            f.write(str(cert))
            f.write(str(cert.secrets))

        certs = _load_certs_from_dir(keydir)
        assert cert.fingerprint in certs
        assert certs[cert.fingerprint].has_secret_keys

    def test_openpgp_crypt_loads_private_keydir(self, tmp_path):
        """
        openpgp_crypt loads certs from both the per-list keydir and the
        base private_keydir, so a list's secret-bearing .asc kept out of
        the per-list git checkout still ends up in self.certs.
        """
        keydir = str(tmp_path / "pgpkeys")
        private_keydir = str(tmp_path / "private_pgpkeys")
        os.makedirs(keydir)
        os.makedirs(private_keydir)

        sub_cert = _generate_cert("Sub <sub@example.com>")
        list_cert = _generate_cert("List <list@example.com>")
        _write_cert_public(keydir, sub_cert)
        _write_cert_public(private_keydir, list_cert)

        cfg = FakeOpenPGPConfig(keydir, private_keydir=private_keydir)
        gc = openpgp_crypt(cfg, account=None, checkkey=False)
        assert sub_cert.fingerprint in gc.certs
        assert list_cert.fingerprint in gc.certs


class TestListKeyAEAD:
    """Warn when the list key advertises AEAD.

    Unpatched GnuPG 2.4 then encrypts mail to the list with LibrePGP's
    OCB format, which sequoia can't decrypt. Only some senders hit it,
    so the admins should hear about it before the first lost mail.
    """

    def _init_list(self, tmp_path, fpr, armored):
        keydir = str(tmp_path / "pgpkeys")
        private_keydir = str(tmp_path / "private_pgpkeys")
        os.makedirs(keydir)
        os.makedirs(private_keydir)
        with open(os.path.join(private_keydir, "list@example.com.asc"), "w") as f:
            f.write(armored)
        cfg = FakeOpenPGPConfig(keydir, private_keydir=private_keydir)
        account = FakeAccount("list@example.com", "List", fingerprint=fpr)
        return openpgp_crypt(cfg, account)

    def test_aead_list_key_warns(self, tmp_path, gpg_aead_list_key, capsys):
        """The warning is returned, not printed while loading the key.

        Printing it there put it at random places in the chkcfg output,
        far away from the list it is about.
        """
        key = gpg_aead_list_key
        gc = self._init_list(tmp_path, key["fpr"], key["secret"])
        assert capsys.readouterr().out == ""
        [warning] = gc.list_key_warnings()
        assert "advertises AEAD" in warning
        assert key["fpr"] in warning

    def test_sequoia_list_key_is_quiet(self, tmp_path):
        """Sequoia keys advertise SEIPDv2 (0x08), which GnuPG 2.4 ignores."""
        cert = _generate_cert("List <list@example.com>")
        gc = self._init_list(tmp_path, cert.fingerprint, str(cert.secrets))
        assert gc.list_key_warnings() == []

    def test_fixed_key_with_old_signature_is_quiet(self, gpg_aead_list_key):
        """Only the newest self-signature counts, like in GnuPG.

        Keyrings and key files often keep the old AEAD self-signature
        next to the fixed one. Warning about it would make admins chase a
        problem they already fixed.
        """
        old = Cert.from_bytes(gpg_aead_list_key["secret"].encode())
        fixed = Cert.from_bytes(gpg_aead_list_key["fixed"].encode())
        merged = fixed.merge(old)
        sigs = [
            p
            for p in pgp_packet.PacketPile.from_bytes(bytes(merged))
            if p.tag == pgp_packet.Tag.Signature
            and p.signature_type == pgp_packet.SignatureType.PositiveCertification
        ]
        assert len(sigs) == 2, "test needs both the old and the fixed signature"
        assert _advertises_aead(old)
        assert not _advertises_aead(merged)


# --- Fingerprint case-normalisation tests ---


class TestFingerprintCase:
    """
    pysequoia's Cert.fingerprint is lowercase; configs traditionally
    write fingerprints uppercase (matches gpg --with-colons output).
    account_config must normalise to lowercase so that
    certs.get(account.fingerprint) hits.
    """

    def test_uppercase_normalised(self):
        cert = _generate_cert("Test <t@example.com>")
        upper = cert.fingerprint.upper()
        cfg = {"name": "Test", "fingerprint": upper, "enabled": True}
        acc = account_config(cfg, "t@example.com", "base")
        assert acc.fingerprint == cert.fingerprint
        assert acc.fingerprint.islower()

    def test_mixedcase_normalised(self):
        cfg = {
            "name": "Test",
            "fingerprint": "AbCdEf1234567890aBcDeF1234567890ABCDEF12",
            "enabled": True,
        }
        acc = account_config(cfg, "t@example.com", "base")
        assert acc.fingerprint == "abcdef1234567890abcdef1234567890abcdef12"

    def test_none_fingerprint_preserved(self):
        cfg = {"name": "Transport User", "use_transport": True, "enabled": True}
        acc = account_config(cfg, "t@example.com", "base")
        assert acc.fingerprint is None

    def test_uppercase_fingerprint_lookup_succeeds(self, sequoia_env, tmp_path):
        """
        Integration check: a YAML config with an uppercase fingerprint
        must produce an account whose fingerprint hits the certs dict
        keyed by pysequoia's lowercase Cert.fingerprint.
        """
        sub_cert = sequoia_env["sub_cert"]
        cfg = {
            "name": "Test Subscriber",
            "fingerprint": sub_cert.fingerprint.upper(),
            "enabled": True,
        }
        sub_acc = account_config(cfg, "subscriber@example.com", "base")

        # _make_openpgp_crypt with checkkey=True drives the very lookup
        # certs.get(account.fingerprint) that used to silently miss.
        gc = _make_openpgp_crypt(
            sequoia_env["cfg"], sub_acc, sequoia_env["certs"], checkkey=True
        )
        assert gc.certs[sub_acc.fingerprint] is sub_cert


# --- sender_info tests ---


class TestOpenPGPSenderInfo:
    def test_with_cert(self, sequoia_env):
        info = openpgp_sender_info(sequoia_env["list_cert"], [])
        assert "OpenPGP" in info.get_info()
        assert "list@example.com" in info.get_info()

    def test_without_cert(self):
        info = openpgp_sender_info(None, [])
        assert "No further information" in info.get_info()

    def test_get_file_with_cert(self, sequoia_env):
        info = openpgp_sender_info(sequoia_env["list_cert"], [])
        fname, data, maintype, subtype = info.get_file()
        assert fname == "list@example.com.asc"
        assert "PGP PUBLIC KEY" in data

    def test_get_file_without_cert(self):
        info = openpgp_sender_info(None, [])
        fname, data, maintype, subtype = info.get_file()
        assert fname is None


# --- Init and key checking tests ---


class TestInit:
    def test_init_valid(self, sequoia_env):
        gc = _make_openpgp_crypt(
            sequoia_env["cfg"], sequoia_env["list_account"], sequoia_env["certs"]
        )
        assert len(gc.certs) == 2

    def test_init_missing_key(self, sequoia_env):
        bad_account = FakeAccount("nobody@example.com", fingerprint="DEADBEEF")
        with pytest.raises(KremailOpenPGPKeyException, match="No public key"):
            _make_openpgp_crypt(sequoia_env["cfg"], bad_account, sequoia_env["certs"])

    def test_init_checkkey_false(self, sequoia_env):
        bad_account = FakeAccount("nobody@example.com", fingerprint="DEADBEEF")
        gc = _make_openpgp_crypt(
            sequoia_env["cfg"], bad_account, sequoia_env["certs"], checkkey=False
        )
        assert gc.account.addr == "nobody@example.com"


class TestCheckKey:
    def test_valid_key(self, sequoia_env):
        gc = _make_openpgp_crypt(
            sequoia_env["cfg"],
            sequoia_env["list_account"],
            sequoia_env["certs"],
            checkkey=False,
        )
        gc.check_key(sequoia_env["sub_account"])

    def test_missing_key(self, sequoia_env):
        gc = _make_openpgp_crypt(
            sequoia_env["cfg"],
            sequoia_env["list_account"],
            sequoia_env["certs"],
            checkkey=False,
        )
        bad_account = FakeAccount("nobody@example.com", fingerprint="DEADBEEF")
        with pytest.raises(KremailOpenPGPKeyException, match="No public key"):
            gc.check_key(bad_account)

    def test_expired_key(self, sequoia_env):
        # Generate a cert, then set its expiration to the past
        expired_cert = _generate_cert("Expired <expired@example.com>")
        signer = expired_cert.secrets.certifier()
        past = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(
            seconds=1
        )
        expired_cert = expired_cert.set_expiration(past, signer)

        certs = dict(sequoia_env["certs"])
        certs[expired_cert.fingerprint] = expired_cert

        gc = _make_openpgp_crypt(
            sequoia_env["cfg"], sequoia_env["list_account"], certs, checkkey=False
        )
        expired_account = FakeAccount(
            "expired@example.com", fingerprint=expired_cert.fingerprint
        )
        with pytest.raises(KremailOpenPGPKeyException, match="expired"):
            gc.check_key(expired_account)

    def test_wrong_uid_strict(self, sequoia_env):
        gc = _make_openpgp_crypt(
            sequoia_env["cfg"],
            sequoia_env["list_account"],
            sequoia_env["certs"],
            checkkey=False,
        )
        wrong_account = FakeAccount(
            "wrong@example.com", fingerprint=sequoia_env["sub_cert"].fingerprint
        )
        with pytest.raises(KremailOpenPGPKeyException, match="not in OpenPGP key"):
            gc.check_key(wrong_account)

    def test_wrong_uid_non_strict(self, sequoia_env, capsys):
        gc = _make_openpgp_crypt(
            sequoia_env["cfg"],
            sequoia_env["list_account"],
            sequoia_env["certs"],
            checkkey=False,
        )
        wrong_account = FakeAccount(
            "wrong@example.com",
            fingerprint=sequoia_env["sub_cert"].fingerprint,
            strict_uid=False,
        )
        # Should not raise, just print warning
        gc.check_key(wrong_account)
        captured = capsys.readouterr()
        assert "strict_uid is off" in captured.out


class _PolicyFilteredCert:
    """
    Wraps a real Cert but reports an empty user_ids list, mimicking a
    cert whose UID-binding signatures all fail sequoia's StandardPolicy
    (the SHA-1 self-signature case from legacy GnuPG keys). bytes()
    still returns the underlying cert's serialised form so the
    packet-level fallback can recover the UIDs.
    """

    def __init__(self, real, user_ids=()):
        self._real = real
        self.fingerprint = real.fingerprint
        self.expiration = real.expiration
        self.user_ids = list(user_ids)

    def __bytes__(self):
        return bytes(self._real)


class TestCheckKeyWeakUidBinding:
    """
    Sequoia's StandardPolicy filters UIDs whose only binding signature
    uses a weak hash (typically SHA-1). For kremail's address-match
    check this is too strict -- the trust anchor is the configured
    fingerprint, and the UID match is just a config sanity guard.
    Falling back to the raw packet view lets legacy GnuPG keys with
    SHA-1 self-signatures keep working.
    """

    def test_weakly_bound_uid_accepted(self, sequoia_env, capsys):
        # Cert physically carries the address but cert.user_ids is
        # empty (mimicking policy filtering). _check_key_addr should
        # find the address via the packet-level fallback and emit a
        # rebind hint to stdout instead of raising.
        real = _generate_cert("Legacy <legacy@example.com>")
        weak = _PolicyFilteredCert(real, user_ids=[])

        gc = _make_openpgp_crypt(
            sequoia_env["cfg"],
            sequoia_env["list_account"],
            sequoia_env["certs"],
            checkkey=False,
        )
        gc._check_key_addr(weak, "legacy@example.com", strict=True)

        captured = capsys.readouterr()
        assert "weak binding signature" in captured.out
        assert "rebind" in captured.out.lower()

    def test_weakly_bound_wrong_address_still_fails(self, sequoia_env):
        # Fallback must not become a rubber stamp -- if the address
        # isn't in the packet-level UIDs either, we still raise.
        real = _generate_cert("Legacy <legacy@example.com>")
        weak = _PolicyFilteredCert(real, user_ids=[])

        gc = _make_openpgp_crypt(
            sequoia_env["cfg"],
            sequoia_env["list_account"],
            sequoia_env["certs"],
            checkkey=False,
        )
        with pytest.raises(KremailOpenPGPKeyException, match="not in OpenPGP key"):
            gc._check_key_addr(weak, "stranger@example.com", strict=True)

    def test_weakly_bound_failure_message_lists_legacy_uids(self, sequoia_env):
        # When falling all the way through to the failure path, the
        # error message should mention the weakly-bound UIDs so the
        # operator can see what's actually on the cert.
        real = _generate_cert("Legacy <legacy@example.com>")
        weak = _PolicyFilteredCert(real, user_ids=[])

        gc = _make_openpgp_crypt(
            sequoia_env["cfg"],
            sequoia_env["list_account"],
            sequoia_env["certs"],
            checkkey=False,
        )
        with pytest.raises(KremailOpenPGPKeyException) as exc:
            gc._check_key_addr(weak, "stranger@example.com", strict=True)
        assert "weakly-bound" in str(exc.value)
        assert "legacy@example.com" in str(exc.value)

    def test_policy_validated_uid_skips_fallback(self, sequoia_env, capsys):
        # When the address is matched in cert.user_ids the function
        # returns without ever invoking the packet-level fallback, so
        # there's no rebind hint printed.
        gc = _make_openpgp_crypt(
            sequoia_env["cfg"],
            sequoia_env["list_account"],
            sequoia_env["certs"],
            checkkey=False,
        )
        gc.check_key(sequoia_env["sub_account"])
        captured = capsys.readouterr()
        assert "weak binding signature" not in captured.out


class TestCheckKeyEncryption:
    """
    Sequoia's StandardPolicy also filters subkey binding signatures
    that use weak hashes. Unlike the UID case, there is no clean
    fallback -- pysequoia.encrypt() refuses to emit ciphertext when
    no subkey passes policy. Detect it at config-check time so the
    failure surfaces with an actionable message instead of a
    "No suitable encryption subkey" RuntimeError mid-distribution.
    """

    def test_healthy_cert_passes(self, sequoia_env):
        # The probe must be a no-op for normal certs generated by
        # modern Sequoia (SHA-256 binding signatures throughout).
        gc = _make_openpgp_crypt(
            sequoia_env["cfg"],
            sequoia_env["list_account"],
            sequoia_env["certs"],
            checkkey=False,
        )
        gc._check_key_encryption(sequoia_env["sub_cert"], "subscriber@example.com")

    def test_no_encryption_subkey_raises(self, sequoia_env):
        # A cert with no policy-valid encryption subkey must surface a
        # clear KremailOpenPGPKeyException pointing at the keyholder.
        broken = _strip_subkeys(_generate_cert("Broken <broken@example.com>"))
        gc = _make_openpgp_crypt(
            sequoia_env["cfg"],
            sequoia_env["list_account"],
            sequoia_env["certs"],
            checkkey=False,
        )
        with pytest.raises(KremailOpenPGPKeyException) as exc:
            gc._check_key_encryption(broken, "broken@example.com")
        msg = str(exc.value)
        assert "no encryption-capable subkey" in msg.lower()
        assert "rebind" in msg.lower()
        assert broken.fingerprint in msg
        assert "broken@example.com" in msg

    def test_check_key_runs_encryption_probe(self, sequoia_env):
        # check_key (the per-subscriber path) must wire through to the
        # encryption probe; otherwise the runtime crash at delivery
        # time isn't prevented.
        broken = _strip_subkeys(_generate_cert("Broken <broken@example.com>"))
        certs = dict(sequoia_env["certs"])
        certs[broken.fingerprint] = broken

        gc = _make_openpgp_crypt(
            sequoia_env["cfg"],
            sequoia_env["list_account"],
            certs,
            checkkey=False,
        )
        broken_account = FakeAccount(
            "broken@example.com", fingerprint=broken.fingerprint
        )
        with pytest.raises(
            KremailOpenPGPKeyException, match="no encryption-capable subkey"
        ):
            gc.check_key(broken_account)

    def test_init_runs_encryption_probe_for_list_cert(self, sequoia_env):
        # The list's own cert flows through __init__ -> _check_key, so
        # a broken list key should also fail loudly at startup -- this
        # protects the operator from deploying a list whose own cert
        # can't be encrypted to (e.g. for archive-loopback flows).
        broken = _strip_subkeys(_generate_cert("Broken List <listbroken@example.com>"))
        certs = {broken.fingerprint: broken}
        # _make_openpgp_crypt with checkkey=True drives _check_key on
        # the account, mimicking the __init__ path.
        broken_account = FakeAccount(
            "listbroken@example.com", fingerprint=broken.fingerprint
        )
        with pytest.raises(
            KremailOpenPGPKeyException, match="no encryption-capable subkey"
        ):
            _make_openpgp_crypt(
                sequoia_env["cfg"], broken_account, certs, checkkey=True
            )

    def test_unrelated_runtime_error_propagates(self, sequoia_env, monkeypatch):
        # The probe matches RuntimeError on substring; any other
        # RuntimeError must propagate untouched so it isn't silently
        # mis-categorised as a weak-binding issue.
        from kremail import openpgp as openpgp_mod

        def _boom(*a, **kw):
            raise RuntimeError("something else entirely")

        monkeypatch.setattr(openpgp_mod, "encrypt", _boom)

        gc = _make_openpgp_crypt(
            sequoia_env["cfg"],
            sequoia_env["list_account"],
            sequoia_env["certs"],
            checkkey=False,
        )
        with pytest.raises(RuntimeError, match="something else entirely"):
            gc._check_key_encryption(sequoia_env["sub_cert"], "subscriber@example.com")


class TestSha1OnlyCert:
    """
    A real gpg-made cert whose bindings are all SHA-1. Unlike the
    _PolicyFilteredCert mock, Cert.user_ids and Cert.expiration raise
    RuntimeError here, and encrypt() refuses the cert outright.
    """

    def _setup(self, sequoia_env, sha1_cert, addr):
        cert = Cert.from_bytes(sha1_cert)
        certs = dict(sequoia_env["certs"])
        certs[cert.fingerprint] = cert
        gc = _make_openpgp_crypt(
            sequoia_env["cfg"], sequoia_env["list_account"], certs, checkkey=False
        )
        return gc, FakeAccount(addr, fingerprint=cert.fingerprint)

    def test_check_key_reports_rebind(self, sequoia_env, sha1_cert, capsys):
        gc, account = self._setup(sequoia_env, sha1_cert, "legacy@example.com")
        with pytest.raises(
            KremailOpenPGPKeyException, match="no encryption-capable subkey"
        ):
            gc.check_key(account)
        assert "weak binding signature" in capsys.readouterr().out

    def test_check_key_uid_mismatch_lists_packet_uids(self, sequoia_env, sha1_cert):
        gc, account = self._setup(sequoia_env, sha1_cert, "stranger@example.com")
        with pytest.raises(
            KremailOpenPGPKeyException, match="not in OpenPGP key"
        ) as exc:
            gc.check_key(account)
        assert "Legacy <legacy@example.com>" in str(exc.value)

    def test_encrypt_raises_kremail_exception(self, sequoia_env, sha1_cert):
        # maillist only freezes the account on our exception types.
        gc, account = self._setup(sequoia_env, sha1_cert, "legacy@example.com")
        msg = msg_from_string("Subject: hi\nContent-Type: text/plain\n\nbody\n")
        with pytest.raises(KremailOpenPGPException, match="Encryption failed"):
            gc.encrypt(msg, account)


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

    def test_encrypt_decrypt_roundtrip(self, sequoia_env):
        cfg_nosign = FakeOpenPGPConfig(sequoia_env["keydir"], sign=False)

        encryptor = _make_openpgp_crypt(
            cfg_nosign, sequoia_env["list_account"], sequoia_env["certs"]
        )
        msg = self._make_msg()
        encryptor.encrypt(msg, sequoia_env["sub_account"])

        ct = msg.get_content_type()
        assert ct == "multipart/encrypted"

        decryptor = _make_openpgp_crypt(
            cfg_nosign, sequoia_env["sub_account"], sequoia_env["certs"]
        )
        sinfo = sender_info(msg)
        result = decryptor.decrypt(msg, sinfo)
        assert result is not None

        body = result.get_payload(decode=True)
        if body is None:
            body = result.get_payload()
        assert "Hello, this is a test message" in str(body)

    def test_encrypt_sign_decrypt_roundtrip(self, sequoia_env):
        cfg_sign = FakeOpenPGPConfig(sequoia_env["keydir"], sign=True)

        encryptor = _make_openpgp_crypt(
            cfg_sign, sequoia_env["list_account"], sequoia_env["certs"]
        )
        msg = self._make_msg()
        encryptor.encrypt(msg, sequoia_env["sub_account"])

        assert msg.get_content_type() == "multipart/encrypted"

        decryptor = _make_openpgp_crypt(
            cfg_sign, sequoia_env["sub_account"], sequoia_env["certs"]
        )
        sinfo = sender_info(msg)
        result = decryptor.decrypt(msg, sinfo)
        assert result is not None
        assert sinfo.info is not None

    def test_encrypt_inline_decrypt_roundtrip(self, sequoia_env):
        cfg_nosign = FakeOpenPGPConfig(sequoia_env["keydir"], sign=False)

        sub_account = FakeAccount(
            sequoia_env["sub_account"].addr,
            fingerprint=sequoia_env["sub_cert"].fingerprint,
            openpgp_plain=True,
        )

        encryptor = _make_openpgp_crypt(
            cfg_nosign, sequoia_env["list_account"], sequoia_env["certs"]
        )
        msg = self._make_msg()
        encryptor.encrypt(msg, sub_account)

        decryptor = _make_openpgp_crypt(
            cfg_nosign, sequoia_env["sub_account"], sequoia_env["certs"]
        )
        sinfo = sender_info(msg)
        result = decryptor.decrypt(msg, sinfo)
        assert result is not None

    def test_encrypt_missing_key(self, sequoia_env):
        cfg = FakeOpenPGPConfig(sequoia_env["keydir"], sign=False)
        encryptor = _make_openpgp_crypt(
            cfg, sequoia_env["list_account"], sequoia_env["certs"]
        )
        msg = self._make_msg()
        bad_account = FakeAccount("nobody@example.com", fingerprint="DEADBEEF")
        with pytest.raises(KremailOpenPGPException, match="No key found"):
            encryptor.encrypt(msg, bad_account)

    def test_decrypt_plain_non_pgp(self, sequoia_env):
        """Decrypting a plain text non-PGP message should return it as-is."""
        cfg = FakeOpenPGPConfig(sequoia_env["keydir"], sign=False)
        decryptor = _make_openpgp_crypt(
            cfg, sequoia_env["list_account"], sequoia_env["certs"]
        )
        msg = self._make_msg()
        sinfo = sender_info(msg)
        result = decryptor.decrypt(msg, sinfo)
        body = result.get_payload(decode=True)
        assert b"Hello, this is a test message" in body


class TestDecryptLibrePGP:
    """GnuPG 2.4 sends a packet that sequoia can't decrypt.

    Unpatched GnuPG 2.4 does this when the recipient key advertises
    AEAD. We can't decrypt it, so decrypt() must at least name the cause
    and point the admins at the list key.
    """

    def _make_msg(self, body, enveloped):
        msg = msg_from_string(
            "From: subscriber@example.com\n"
            "To: list@example.com\n"
            "Subject: Test message\n"
            "Content-Type: text/plain\n"
            "Message-ID: <ocb@example.com>\n"
            "Return-Path: <subscriber@example.com>\n"
            "\n" + body
        )
        if enveloped:
            msg_set_openpgp_payload(msg, body, "list@example.com")
        return msg

    def _decryptor(self, sequoia_env):
        cfg = FakeOpenPGPConfig(sequoia_env["keydir"], sign=False)
        return _make_openpgp_crypt(
            cfg, sequoia_env["list_account"], sequoia_env["certs"]
        )

    @pytest.mark.parametrize("enveloped", [True, False], ids=["pgpmime", "inline"])
    def test_ocb_packet_raises_librepgp_exception(
        self, sequoia_env, gpg_ocb_encrypt, enveloped
    ):
        enc = gpg_ocb_encrypt(sequoia_env["list_cert"], b"Hello, OCB.\n")
        msg = self._make_msg(enc, enveloped)
        with pytest.raises(KremailOpenPGPLibrePGPException, match="list key"):
            self._decryptor(sequoia_env).decrypt(msg, sender_info(msg))

    @pytest.mark.parametrize("enveloped", [True, False], ids=["pgpmime", "inline"])
    def test_other_failures_are_not_blamed_on_ocb(self, sequoia_env, enveloped):
        """A standard message we can't decrypt must not get the OCB hint.

        Otherwise senders get told to change a GnuPG setting they never
        set.
        """
        enc = encrypt(b"Hello.\n", recipients=[sequoia_env["sub_cert"]]).decode()
        msg = self._make_msg(enc, enveloped)
        with pytest.raises(Exception) as excinfo:
            self._decryptor(sequoia_env).decrypt(msg, sender_info(msg))
        assert not isinstance(excinfo.value, KremailOpenPGPLibrePGPException)
