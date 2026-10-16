# SPDX-License-Identifier: GPL-2.0-only

"""End-to-end tests for tools/list-sanity-check.py.

Exercises the workstation-side checker against a controlled list
directory (list.yaml + .pgpkeys/ + .certs/) for each subscriber
shape we expect to see in the wild.
"""

import datetime
import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pysequoia import Cert
from pysequoia import packet as pgp_packet

REPO = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO / "tools" / "list-sanity-check.py"


def _load_script():
    """Load tools/list-sanity-check.py as a module.

    Same trick as test_config_migrate: the script lives outside the
    importable package, so we hand-load it via importlib. That way
    main() can be called directly with patched argv, which is much
    faster than spinning up a subprocess per test.
    """
    spec = importlib.util.spec_from_file_location("list_sanity_check", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sanity = _load_script()


# --- Helpers ---


def _generate_pgp(user_id):
    return Cert.generate(user_id=user_id)


def _strip_pgp_subkeys(cert):
    """Reconstruct cert without subkey packets.

    Modern pysequoia won't emit SHA-1 binding signatures, so we
    can't reproduce the "encryption subkey only has SHA-1 binding"
    case directly. Stripping subkeys produces the same observable
    failure -- pysequoia.encrypt() raises "No suitable encryption
    subkey" -- which is what list-sanity-check is meant to catch.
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


def _expire_pgp(cert):
    signer = cert.secrets.certifier()
    past = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=10)
    return cert.set_expiration(past, signer)


def _write_pgp(keydir, cert):
    keydir.mkdir(parents=True, exist_ok=True)
    path = keydir / (cert.fingerprint + ".asc")
    path.write_text(str(cert))


def _generate_smime_cert(email, not_before=None, not_after=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if not_before is None:
        not_before = datetime.datetime.now(datetime.timezone.utc)
    if not_after is None:
        not_after = not_before + datetime.timedelta(days=365)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, email),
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


def _write_smime(certdir, addr, cert):
    certdir.mkdir(parents=True, exist_ok=True)
    path = certdir / (addr + ".crt")
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _make_listdir(tmp_path, list_yaml):
    listdir = tmp_path / "mylist"
    listdir.mkdir()
    (listdir / "list.yaml").write_text(list_yaml)
    return listdir


def _run(monkeypatch, capsys, *args, expect_exit):
    """Invoke main() with patched argv; assert the exit code."""
    monkeypatch.setattr("sys.argv", ["list-sanity-check.py", *args])
    with pytest.raises(SystemExit) as exc:
        sanity.main()
    captured = capsys.readouterr()
    assert exc.value.code == expect_exit, (
        "expected exit %s, got %s\nstdout:\n%s\nstderr:\n%s"
        % (expect_exit, exc.value.code, captured.out, captured.err)
    )
    return captured


# --- Tests ---


class TestListYamlValidation:
    def test_missing_listdir_arg_uses_cwd(self, tmp_path, monkeypatch, capsys):
        monkeypatch.chdir(tmp_path)
        # No list.yaml -> early error.
        out = _run(monkeypatch, capsys, expect_exit=1)
        assert "list.yaml not found" in out.err

    def test_missing_list_yaml(self, tmp_path, monkeypatch, capsys):
        listdir = tmp_path / "empty"
        listdir.mkdir()
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "list.yaml not found" in out.err

    def test_invalid_yaml(self, tmp_path, monkeypatch, capsys):
        listdir = _make_listdir(tmp_path, "subscribers: : :\n  not yaml")
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "failed to parse" in out.err

    def test_missing_subscribers_section(self, tmp_path, monkeypatch, capsys):
        # An empty yaml file is treated as "no subscribers section" --
        # almost certainly a typo, so flag it.
        listdir = _make_listdir(tmp_path, "")
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "no 'subscribers:' section" in out.err

    def test_empty_subscribers_map_is_valid(self, tmp_path, monkeypatch, capsys):
        # A list with no subscribers yet (subscribers: {}) is a valid
        # state -- e.g., a list directory that's just been initialised.
        listdir = _make_listdir(tmp_path, "subscribers: {}\n")
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=0)
        assert "OK (0 subscribers" in out.out

    def test_invalid_email_address(self, tmp_path, monkeypatch, capsys):
        listdir = _make_listdir(
            tmp_path,
            """
subscribers:
 not-an-email:
  name: Bogus
  enabled: True
  use_transport: True
""",
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "schema" in out.err
        assert "Invalid email address" in out.err

    def test_missing_subscriber_name(self, tmp_path, monkeypatch, capsys):
        listdir = _make_listdir(
            tmp_path,
            """
subscribers:
 nameless@example.com:
  enabled: True
  use_transport: True
""",
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "Missing config entry" in out.err
        assert "name" in out.err


class TestOpenPGPSubscribers:
    def test_healthy_key_passes(self, tmp_path, monkeypatch, capsys):
        cert = _generate_pgp("Alice <alice@example.com>")
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        _write_pgp(listdir / ".pgpkeys", cert)
        (listdir / "list.yaml").write_text(
            f"""
subscribers:
 alice@example.com:
  name: Alice
  enabled: True
  fingerprint: '{cert.fingerprint.upper()}'
"""
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=0)
        assert "[ OK ] Alice <alice@example.com>" in out.out
        assert "1 ok" in out.out

    def test_missing_key_fails(self, tmp_path, monkeypatch, capsys):
        # Subscriber's fingerprint is configured but no .pgpkeys/*.asc
        # contains a matching cert.
        cert = _generate_pgp("Bob <bob@example.com>")
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        (listdir / ".pgpkeys").mkdir()  # empty
        (listdir / "list.yaml").write_text(
            f"""
subscribers:
 bob@example.com:
  name: Bob
  enabled: True
  fingerprint: '{cert.fingerprint.upper()}'
"""
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "[FAIL] Bob <bob@example.com>" in out.out
        assert "No public key found" in out.out

    def test_expired_key_fails(self, tmp_path, monkeypatch, capsys):
        cert = _expire_pgp(_generate_pgp("Carol <carol@example.com>"))
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        _write_pgp(listdir / ".pgpkeys", cert)
        (listdir / "list.yaml").write_text(
            f"""
subscribers:
 carol@example.com:
  name: Carol
  enabled: True
  fingerprint: '{cert.fingerprint.upper()}'
"""
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "[FAIL] Carol <carol@example.com>" in out.out
        assert "expired" in out.out

    def test_no_usable_encryption_subkey_fails(self, tmp_path, monkeypatch, capsys):
        # Cert with subkeys stripped -- pysequoia.encrypt() refuses to
        # emit ciphertext, the same failure shape as a real cert whose
        # only encryption subkey has a SHA-1 binding signature.
        broken = _strip_pgp_subkeys(_generate_pgp("Dan <dan@example.com>"))
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        _write_pgp(listdir / ".pgpkeys", broken)
        (listdir / "list.yaml").write_text(
            f"""
subscribers:
 dan@example.com:
  name: Dan
  enabled: True
  fingerprint: '{broken.fingerprint.upper()}'
"""
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "[FAIL] Dan <dan@example.com>" in out.out
        assert "no encryption-capable subkey" in out.out
        assert "tools/rebind-modern-hash.py" in out.out

    def _sha1_listdir(self, tmp_path, sha1_cert, addr):
        cert = Cert.from_bytes(sha1_cert)
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        _write_pgp(listdir / ".pgpkeys", cert)
        (listdir / "list.yaml").write_text(
            f"""
subscribers:
 {addr}:
  name: Legacy
  enabled: True
  fingerprint: '{cert.fingerprint.upper()}'
"""
        )
        return listdir

    def test_sha1_only_cert_fails_with_rebind_hint(
        self, sha1_cert, tmp_path, monkeypatch, capsys
    ):
        # Cert.expiration and Cert.user_ids raise on this cert instead
        # of returning values; the run must still reach a per-subscriber
        # verdict rather than dying with a traceback.
        listdir = self._sha1_listdir(tmp_path, sha1_cert, "legacy@example.com")
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "[FAIL] Legacy <legacy@example.com>" in out.out
        assert "no encryption-capable subkey" in out.out
        assert "tools/rebind-modern-hash.py" in out.out

    def test_weak_uid_match_warns_with_rebind_tool(self, tmp_path, monkeypatch, capsys):
        # A cert whose UID binding is weak but whose encryption subkey is
        # fine can't be built with pysequoia or gpg, so force the weak
        # match on an otherwise healthy cert.
        cert = _generate_pgp("Wanda <wanda@example.com>")
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        _write_pgp(listdir / ".pgpkeys", cert)
        (listdir / "list.yaml").write_text(
            f"""
subscribers:
 wanda@example.com:
  name: Wanda
  enabled: True
  fingerprint: '{cert.fingerprint.upper()}'
"""
        )
        monkeypatch.setattr(sanity, "_addr_in_cert", lambda cert, addr: "weak")
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=0)
        assert "[WARN] Wanda <wanda@example.com>" in out.out
        assert "tools/rebind-modern-hash.py" in out.out

    def test_sha1_only_cert_uid_mismatch_lists_packet_uids(
        self, sha1_cert, tmp_path, monkeypatch, capsys
    ):
        # No policy-valid UIDs exist, so the mismatch message must fall
        # back to the raw UID packets instead of claiming "(none)".
        listdir = self._sha1_listdir(tmp_path, sha1_cert, "other@example.com")
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "[FAIL] Legacy <other@example.com>" in out.out
        assert "Legacy <legacy@example.com>" in out.out
        assert "(none)" not in out.out

    def test_uid_mismatch_fails(self, tmp_path, monkeypatch, capsys):
        # The fingerprint resolves to a cert, but the subscriber's
        # email address isn't on it. This is the classic "list admin
        # pasted the wrong fingerprint" mistake.
        cert = _generate_pgp("Other <other@example.com>")
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        _write_pgp(listdir / ".pgpkeys", cert)
        (listdir / "list.yaml").write_text(
            f"""
subscribers:
 wrong@example.com:
  name: Wrong
  enabled: True
  fingerprint: '{cert.fingerprint.upper()}'
"""
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "[FAIL] Wrong <wrong@example.com>" in out.out
        assert "not in OpenPGP key" in out.out


class TestSmimeSubscribers:
    def test_healthy_smime_cert_passes(self, tmp_path, monkeypatch, capsys):
        cert = _generate_smime_cert("erin@example.com")
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        _write_smime(listdir / ".certs", "erin@example.com", cert)
        (listdir / "list.yaml").write_text(
            """
subscribers:
 erin@example.com:
  name: Erin
  enabled: True
  use_smime: True
"""
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=0)
        assert "[ OK ] Erin <erin@example.com>" in out.out
        assert "S/MIME" in out.out

    def test_missing_smime_cert_fails(self, tmp_path, monkeypatch, capsys):
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        (listdir / ".certs").mkdir()  # empty
        (listdir / "list.yaml").write_text(
            """
subscribers:
 fred@example.com:
  name: Fred
  enabled: True
  use_smime: True
"""
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "[FAIL] Fred <fred@example.com>" in out.out
        assert "not loadable" in out.out

    def test_expired_smime_cert_fails(self, tmp_path, monkeypatch, capsys):
        far_past = datetime.datetime(2010, 1, 1, tzinfo=datetime.timezone.utc)
        long_gone = datetime.datetime(2011, 1, 1, tzinfo=datetime.timezone.utc)
        cert = _generate_smime_cert(
            "gus@example.com", not_before=far_past, not_after=long_gone
        )
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        _write_smime(listdir / ".certs", "gus@example.com", cert)
        (listdir / "list.yaml").write_text(
            """
subscribers:
 gus@example.com:
  name: Gus
  enabled: True
  use_smime: True
"""
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "[FAIL] Gus <gus@example.com>" in out.out
        assert "expired" in out.out

    def test_smime_email_mismatch_fails(self, tmp_path, monkeypatch, capsys):
        # Cert is for hank@example.com but listed as henry@example.com.
        cert = _generate_smime_cert("hank@example.com")
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        _write_smime(listdir / ".certs", "henry@example.com", cert)
        (listdir / "list.yaml").write_text(
            """
subscribers:
 henry@example.com:
  name: Henry
  enabled: True
  use_smime: True
"""
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "[FAIL] Henry <henry@example.com>" in out.out
        assert "not matching" in out.out


class TestSkippedSubscribers:
    def test_disabled_subscriber_skipped(self, tmp_path, monkeypatch, capsys):
        # No matching key exists, but disabled means we don't even
        # look. Exit must still be 0.
        listdir = _make_listdir(
            tmp_path,
            """
subscribers:
 sleep@example.com:
  name: Sleeper
  enabled: False
  fingerprint: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
""",
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=0)
        assert "[SKIP] Sleeper <sleep@example.com>" in out.out
        assert "disabled" in out.out

    def test_transport_subscriber_skipped(self, tmp_path, monkeypatch, capsys):
        # use_transport means kremail relies on SMTP TLS; no key is
        # checked locally and the entry is OK as-is.
        listdir = _make_listdir(
            tmp_path,
            """
subscribers:
 trans@example.com:
  name: Transport
  enabled: True
  use_transport: True
""",
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=0)
        assert "[SKIP] Transport <trans@example.com>" in out.out
        assert "transport" in out.out


class TestQuietMode:
    def test_quiet_hides_ok_lines(self, tmp_path, monkeypatch, capsys):
        ok_cert = _generate_pgp("Iris <iris@example.com>")
        bad_cert = _generate_pgp("Joe <joe@example.com>")  # not in keydir
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        _write_pgp(listdir / ".pgpkeys", ok_cert)
        (listdir / "list.yaml").write_text(
            f"""
subscribers:
 iris@example.com:
  name: Iris
  enabled: True
  fingerprint: '{ok_cert.fingerprint.upper()}'

 joe@example.com:
  name: Joe
  enabled: True
  fingerprint: '{bad_cert.fingerprint.upper()}'
"""
        )
        out = _run(monkeypatch, capsys, "--quiet", str(listdir), expect_exit=1)
        # OK line suppressed, FAIL line still shown.
        assert "iris@example.com" not in out.out
        assert "[FAIL] Joe <joe@example.com>" in out.out


@pytest.fixture
def gpg_keyring_with_demo_key(tmp_path):
    """Set up a temp GNUPGHOME with one usable key.

    Returns (uppercase_fingerprint, gnupghome_path). Skipped on hosts
    without gpg(1) -- the rest of the file still runs. The key uses
    modern hash algorithms (no --cert-digest-algo override) so the
    auto-imported cert passes the sanity check end-to-end.
    """
    gpg = shutil.which("gpg")
    if gpg is None:
        pytest.skip("gpg not available")
    gnupghome = tmp_path / "gnupghome"
    gnupghome.mkdir(mode=0o700)
    env = {"GNUPGHOME": str(gnupghome), "PATH": "/usr/bin:/bin"}
    subprocess.run(  # noqa: S603
        [
            gpg,
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-generate-key",
            "Demo <demo@example.com>",
            "default",
            "default",
            "2y",
        ],
        env=env,
        check=True,
        capture_output=True,
    )
    res = subprocess.run(  # noqa: S603
        [gpg, "--with-colons", "--list-keys", "demo@example.com"],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    fpr = None
    for line in res.stdout.splitlines():
        if line.startswith("fpr:"):
            fpr = line.split(":")[9]
            break
    assert fpr is not None
    return fpr, gnupghome


class TestAutoImport:
    """End-to-end --import-from-keyring tests against a real gpg keyring.

    The auto-import path is the one place where this script writes to
    the working tree, so it's worth covering with real gpg invocations
    rather than mocking subprocess. monkeypatch.setenv("GNUPGHOME") is
    inherited by the script's gpg subprocess, so the test's keyring
    is what gets queried.
    """

    def _make_listdir(self, tmp_path, addr, fpr):
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        (listdir / "list.yaml").write_text(
            f"""
subscribers:
 {addr}:
  name: Demo
  enabled: True
  fingerprint: '{fpr}'
"""
        )
        return listdir

    def test_auto_imports_when_key_in_keyring(
        self, gpg_keyring_with_demo_key, tmp_path, monkeypatch, capsys
    ):
        fpr, gnupghome = gpg_keyring_with_demo_key
        monkeypatch.setenv("GNUPGHOME", str(gnupghome))
        listdir = self._make_listdir(tmp_path, "demo@example.com", fpr)
        out = _run(
            monkeypatch,
            capsys,
            "--import-from-keyring",
            str(listdir),
            expect_exit=0,
        )
        # File got written to the conventional location.
        keypath = listdir / ".pgpkeys" / ("%s.asc" % fpr)
        assert keypath.is_file()
        # Subscriber check now passes, with the auto-import annotation.
        assert "[ OK ] Demo <demo@example.com>" in out.out
        assert "(auto-imported)" in out.out
        # Footer reminds the admin to git add.
        assert "Auto-imported keys" in out.out
        assert "git add" in out.out
        assert "(Demo <demo@example.com>)" in out.out

    def test_no_auto_import_without_flag(
        self, gpg_keyring_with_demo_key, tmp_path, monkeypatch, capsys
    ):
        # Sanity: the existing FAIL behavior is preserved when the
        # admin doesn't pass --import-from-keyring. The script must
        # not silently start writing files just because gpg has the
        # key.
        fpr, gnupghome = gpg_keyring_with_demo_key
        monkeypatch.setenv("GNUPGHOME", str(gnupghome))
        listdir = self._make_listdir(tmp_path, "demo@example.com", fpr)
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "[FAIL] Demo <demo@example.com>" in out.out
        assert "(auto-imported)" not in out.out
        assert "Auto-imported keys" not in out.out
        # No .pgpkeys/ should have been created.
        keydir = listdir / ".pgpkeys"
        assert not keydir.exists() or list(keydir.iterdir()) == []

    def test_unknown_fingerprint_not_imported(
        self, gpg_keyring_with_demo_key, tmp_path, monkeypatch, capsys
    ):
        # A fingerprint that isn't in the keyring is a no-op for the
        # importer. The subscriber still FAILs, no .asc file appears,
        # and the footer is suppressed since nothing was written.
        _, gnupghome = gpg_keyring_with_demo_key
        monkeypatch.setenv("GNUPGHOME", str(gnupghome))
        bogus = "0000111122223333444455556666777788889999"
        listdir = self._make_listdir(tmp_path, "ghost@example.com", bogus)
        out = _run(
            monkeypatch,
            capsys,
            "--import-from-keyring",
            str(listdir),
            expect_exit=1,
        )
        assert "[FAIL] Demo <ghost@example.com>" in out.out
        assert "Auto-imported keys" not in out.out
        keydir = listdir / ".pgpkeys"
        assert not keydir.exists() or list(keydir.iterdir()) == []


class TestSummary:
    def test_summary_counts_match(self, tmp_path, monkeypatch, capsys):
        # 1 OK, 1 FAIL, 1 SKIP -- cover the counters end-to-end so a
        # future refactor that re-orders the loop can't quietly
        # mis-count.
        ok_cert = _generate_pgp("OK <ok@example.com>")
        bad_cert = _generate_pgp("Bad <bad@example.com>")  # not in keydir
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        _write_pgp(listdir / ".pgpkeys", ok_cert)
        (listdir / "list.yaml").write_text(
            f"""
subscribers:
 ok@example.com:
  name: OK
  enabled: True
  fingerprint: '{ok_cert.fingerprint.upper()}'

 bad@example.com:
  name: Bad
  enabled: True
  fingerprint: '{bad_cert.fingerprint.upper()}'

 zzz@example.com:
  name: Sleeper
  enabled: False
  use_transport: True
"""
        )
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=1)
        assert "1 ok" in out.out
        assert "1 skipped" in out.out
        assert "1 failed" in out.out


class TestLayout:
    @pytest.mark.parametrize("quiet", [False, True])
    def test_detail_column_fits_longest_label(
        self, quiet, tmp_path, monkeypatch, capsys
    ):
        # The disabled subscriber's line is hidden under --quiet, but
        # its long label must still set the column so the layout stays
        # the same with and without the flag.
        long_label = "Somebody With A Rather Long Name <long@example.com>"
        listdir = _make_listdir(
            tmp_path,
            """
subscribers:
 al@example.com:
  name: Al
  enabled: True
  fingerprint: '0000111122223333444455556666777788889999'

 long@example.com:
  name: Somebody With A Rather Long Name
  enabled: False
""",
        )
        monkeypatch.delenv("NO_COLOR", raising=False)
        args = ["--quiet"] if quiet else []
        out = _run(monkeypatch, capsys, *args, str(listdir), expect_exit=1)
        rows = [line for line in out.out.splitlines() if line.startswith("[")]
        detail_col = len("[FAIL] ") + len(long_label) + 1
        fail_row = next(r for r in rows if r.startswith("[FAIL] Al <al@example.com> "))
        assert fail_row[detail_col:].startswith("OpenPGP: No public key found")
        if quiet:
            assert len(rows) == 1
        else:
            skip_row = next(r for r in rows if r.startswith("[SKIP] "))
            assert skip_row == "[SKIP] %s disabled" % long_label


class TestColor:
    @pytest.mark.parametrize(
        ("isatty", "no_color", "colored"),
        [
            (True, None, True),
            (True, "1", False),  # https://no-color.org opt-out
            (False, None, False),  # piped output must stay grep-able
        ],
    )
    def test_tag_coloring(
        self, isatty, no_color, colored, tmp_path, monkeypatch, capsys
    ):
        cert = _generate_pgp("Alice <alice@example.com>")
        listdir = tmp_path / "mylist"
        listdir.mkdir()
        _write_pgp(listdir / ".pgpkeys", cert)
        (listdir / "list.yaml").write_text(
            f"""
subscribers:
 alice@example.com:
  name: Alice
  enabled: True
  fingerprint: '{cert.fingerprint.upper()}'
"""
        )
        monkeypatch.setattr("sys.stdout.isatty", lambda: isatty)
        if no_color is None:
            monkeypatch.delenv("NO_COLOR", raising=False)
        else:
            monkeypatch.setenv("NO_COLOR", no_color)
        out = _run(monkeypatch, capsys, str(listdir), expect_exit=0)
        if colored:
            assert "\033[32m[ OK ]\033[0m Alice <alice@example.com>" in out.out
        else:
            assert "\033[" not in out.out
            assert "[ OK ] Alice <alice@example.com>" in out.out
