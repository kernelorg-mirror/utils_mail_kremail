# SPDX-License-Identifier: GPL-2.0-only

"""End-to-end tests for tools/rebind-modern-hash.py.

The interesting test case -- a cert with SHA-1 binding signatures --
can't be constructed with pysequoia alone (it refuses to emit weak
binding sigs by design). We use gpg(1) with --cert-digest-algo SHA1
when available to produce a real legacy-shaped cert; the SHA-1 tests
skip cleanly on hosts without gpg.
"""

import importlib.util
import os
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


class TestTempKeyringCleanup:
    """A key from a file or stdin goes into a temp keyring.

    gpg starts an agent for it, and both outlived the script: every run
    left a keyring in the temp directory and an agent that never exits.
    """

    @pytest.mark.parametrize(
        "args, key, expect_exit",
        [
            (["-"], "clean", 0),
            (["--verify", "-"], "sha1", 1),
        ],
        ids=["all-ok-exit", "weak-binding-exit"],
    )
    def test_keyring_and_agent_removed(
        self, monkeypatch, capsys, request, args, key, expect_exit
    ):
        if key == "clean":
            key_bytes = bytes(Cert.generate(user_id="Dave <dave@example.com>"))
        else:
            key_bytes = request.getfixturevalue("sha1_cert")

        homes = []
        import_to_temp = rebind._import_to_temp

        def record_home(gpg, data):
            home, fpr = import_to_temp(gpg, data)
            homes.append(home)
            return home, fpr

        monkeypatch.setattr(rebind, "_import_to_temp", record_home)
        _run(monkeypatch, capsys, *args, expect_exit=expect_exit, stdin_bytes=key_bytes)

        [home] = homes
        assert not os.path.exists(home)
        pgrep = shutil.which("pgrep")
        if pgrep:
            res = subprocess.run(
                [pgrep, "-f", "gpg-agent.*--homedir %s" % home],
                capture_output=True,
            )
            assert res.returncode == 1, "gpg-agent still running for %s" % home


# --- SHA-1 detection (requires gpg) ---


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


# --- Revoked / expired filtering (parser-level, no gpg needed) ---


class TestSkipDeadBindings:
    """Mock colon output covers the validity-letter filter.

    Building a real cert with a revoked subkey via gpg is fiddly
    (--quick-revoke-key doesn't exist; you need an --edit-key + revkey
    + select-by-fpr ceremony), so we feed `_parse_list_sigs` and
    `_print_status` directly. The validity letters used here -- 'r'
    revoked, 'e' expired, 'i' invalid -- are gpg's own (see
    `gnupg/doc/DETAILS`).
    """

    PRIMARY_FPR = "AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555"
    PRIMARY_KEYID = "DDDD4444EEEE5555"

    def _colon_doc(self, sub_validity):
        # Minimal --with-colons --list-sigs doc: one primary, one UID,
        # one subkey whose self-binding sig is SHA-1 (hash id 2).
        return (
            "tru::1:1700000000:0:3:1:5\n"
            "pub:u:255:22:%s:1700000000:::-:::scESC:::::ed25519:::0:\n"
            "fpr:::::::::%s:\n"
            "uid:u::::1700000000::AAA::Test <t@example.com>::::::::::0:\n"
            "sig:::22:%s:1700000000::::Test:13x::%s:::2:\n"
            "sub:%s:255:18:7777888899990000:1700000000::::::e:::::cv25519::\n"
            "fpr:::::::::1111222233334444555566667777888899990000:\n"
            "sig:::22:%s:1700000000::::Test:18x::%s:::2:\n"
        ) % (
            self.PRIMARY_KEYID,
            self.PRIMARY_FPR,
            self.PRIMARY_KEYID,
            self.PRIMARY_FPR,
            sub_validity,
            self.PRIMARY_KEYID,
            self.PRIMARY_FPR,
        )

    def test_revoked_subkey_skipped(self, capsys):
        primary_fp, primary_keyid, items = rebind._parse_list_sigs(self._colon_doc("r"))
        assert primary_fp == self.PRIMARY_FPR
        weak_uids, weak_subkeys = rebind._print_status(items, primary_keyid)
        out = capsys.readouterr().out
        assert "[SKIP] Sub #1" in out
        assert "(revoked)" in out
        # Critical: the revoked subkey must NOT appear in the recipe input.
        assert weak_subkeys == []

    def test_expired_subkey_skipped(self, capsys):
        _, primary_keyid, items = rebind._parse_list_sigs(self._colon_doc("e"))
        weak_uids, weak_subkeys = rebind._print_status(items, primary_keyid)
        out = capsys.readouterr().out
        assert "[SKIP] Sub #1" in out
        assert "(expired)" in out
        assert weak_subkeys == []

    def test_active_weak_subkey_still_flagged(self, capsys):
        # Sanity: a subkey with validity 'u' (ultimate) still gets the
        # normal [WEAK] treatment, so we know the filter isn't too eager.
        _, primary_keyid, items = rebind._parse_list_sigs(self._colon_doc("u"))
        weak_uids, weak_subkeys = rebind._print_status(items, primary_keyid)
        out = capsys.readouterr().out
        assert "[WEAK] Sub #1" in out
        assert len(weak_subkeys) == 1
