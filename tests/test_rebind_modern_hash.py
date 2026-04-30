# SPDX-License-Identifier: GPL-2.0-only

"""End-to-end tests for tools/rebind-modern-hash.py.

The interesting test case -- a cert with SHA-1 binding signatures --
can't be constructed with pysequoia alone (it refuses to emit weak
binding sigs by design). We use gpg(1) with --cert-digest-algo SHA1
when available to produce a real legacy-shaped cert; the SHA-1 tests
skip cleanly on hosts without gpg.
"""

import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest
from pysequoia import Cert

REPO = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO / "tools" / "rebind-modern-hash.py"


def _load_script():
    spec = importlib.util.spec_from_file_location("rebind_modern_hash", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rebind = _load_script()


def _run(monkeypatch, capsys, *args, expect_exit, stdin_bytes=None):
    """Invoke main() with patched argv and (optionally) patched stdin."""
    monkeypatch.setattr("sys.argv", ["rebind-modern-hash.py", *args])
    if stdin_bytes is not None:
        # Patch sys.stdin.buffer so the tool reads our bytes; isatty()
        # must return False for the script's "stdin is piped" branch.
        import io

        class _FakeStdin:
            def __init__(self, b):
                self.buffer = io.BytesIO(b)

            def isatty(self):
                return False

        monkeypatch.setattr("sys.stdin", _FakeStdin(stdin_bytes))
    with pytest.raises(SystemExit) as exc:
        rebind.main()
    captured = capsys.readouterr()
    assert exc.value.code == expect_exit, (
        "expected exit %s, got %s\nstdout:\n%s\nstderr:\n%s"
        % (expect_exit, exc.value.code, captured.out, captured.err)
    )
    return captured


# --- Argument handling ---


class TestArgHandling:
    def test_no_input_dies(self, monkeypatch, capsys):
        # No --fpr, no positional, no piped stdin -> error.
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        out = _run(monkeypatch, capsys, expect_exit=2)
        assert "provide a key" in out.err

    def test_fpr_and_path_conflict(self, monkeypatch, capsys, tmp_path):
        out = _run(
            monkeypatch,
            capsys,
            "--fpr",
            "AAAA" * 10,
            str(tmp_path / "x"),
            expect_exit=2,
        )
        assert "either --fpr or" in out.err

    def test_invalid_fpr_format(self, monkeypatch, capsys):
        # --fpr should reject anything that isn't 40 (or 64) hex chars,
        # before we even shell out to gpg. Otherwise an attacker who
        # controls the argument could try to inject gpg flags.
        out = _run(monkeypatch, capsys, "--fpr", "not-a-fingerprint", expect_exit=2)
        assert "invalid fingerprint" in out.err

    def test_missing_file_dies(self, monkeypatch, capsys, tmp_path):
        out = _run(monkeypatch, capsys, str(tmp_path / "nope.pgp"), expect_exit=2)
        assert "could not load" in out.err


# --- Clean cert path ---


class TestCleanCert:
    def test_freshly_generated_reports_all_ok(self, monkeypatch, capsys):
        # pysequoia-generated certs use SHA-512 by default for every
        # binding; the tool should report all-OK and exit 0.
        cert = Cert.generate(user_id="Alice <alice@example.com>")
        out = _run(monkeypatch, capsys, "-", expect_exit=0, stdin_bytes=bytes(cert))
        assert "[ OK ] UID #1" in out.out
        assert "SHA512" in out.out
        assert "All UID and subkey bindings use modern hash algorithms" in out.out

    def test_verify_on_clean_exits_zero(self, monkeypatch, capsys):
        cert = Cert.generate(user_id="Bob <bob@example.com>")
        out = _run(
            monkeypatch,
            capsys,
            "--verify",
            "-",
            expect_exit=0,
            stdin_bytes=bytes(cert),
        )
        # --verify suppresses the recipe but keeps the status table.
        assert "[ OK ]" in out.out
        assert "edit-key" not in out.out  # no rebind recipe

    def test_clean_recipe_not_printed(self, monkeypatch, capsys):
        cert = Cert.generate(user_id="Carol <carol@example.com>")
        out = _run(monkeypatch, capsys, "-", expect_exit=0, stdin_bytes=bytes(cert))
        # Nothing weak -> no rebind block.
        assert "edit-key" not in out.out


# --- SHA-1 detection (requires gpg) ---


@pytest.fixture
def sha1_cert(tmp_path):
    """Generate a real cert with SHA-1 binding signatures via gpg.

    pysequoia won't emit SHA-1 bindings, so we bootstrap one with
    gpg --cert-digest-algo SHA1 and export it. Skipped if gpg isn't
    on PATH -- the rest of the file still runs.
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
            "--cert-digest-algo",
            "SHA1",
            "--quick-generate-key",
            "Legacy <legacy@example.com>",
            "default",
            "default",
            "2y",
        ],
        env=env,
        check=True,
        capture_output=True,
    )
    res = subprocess.run(  # noqa: S603
        [gpg, "--export", "legacy@example.com"],
        env=env,
        check=True,
        capture_output=True,
    )
    return res.stdout


class TestSha1Detection:
    def test_sha1_cert_flagged_weak(self, sha1_cert, monkeypatch, capsys):
        out = _run(monkeypatch, capsys, "-", expect_exit=1, stdin_bytes=sha1_cert)
        assert "[WEAK] UID #1" in out.out
        assert "SHA1" in out.out
        assert "weakly-bound" in out.out

    def test_sha1_cert_recipe_includes_uid_and_subkey(
        self, sha1_cert, monkeypatch, capsys
    ):
        out = _run(monkeypatch, capsys, "-", expect_exit=1, stdin_bytes=sha1_cert)
        # Recipe must emit a --quick-set-primary-uid line (UID rebind)
        # and a --quick-set-expire line (subkey rebind), and force a
        # modern cert-digest-algo on each.
        assert "--cert-digest-algo SHA512" in out.out
        assert "--quick-set-primary-uid" in out.out
        assert "--quick-set-expire" in out.out
        # The fixture key's UID should appear as a shell-quoted argument.
        assert "legacy@example.com" in out.out

    def test_sha1_cert_verify_exits_one(self, sha1_cert, monkeypatch, capsys):
        out = _run(
            monkeypatch,
            capsys,
            "--verify",
            "-",
            expect_exit=1,
            stdin_bytes=sha1_cert,
        )
        assert "[WEAK]" in out.out
        # --verify suppresses the recipe even when there's something to fix.
        assert "edit-key" not in out.out
