# SPDX-License-Identifier: GPL-2.0-only

"""Tests for tools/resign-modern-hash.py.

Structure mirrors test_rebind_modern_hash.py. The three test layers are:

  1. Pure unit tests (_unescape_uid, _parse_keyring_sigs, _classify_uid_cert,
     _analyze_key_certs, _recipe_args) -- no gpg needed, synthetic colon fixtures.

  2. Argument-handling tests -- requires gpg on PATH (for _gpg_bin() to
     succeed), but never reaches a scanning call.

  3. Full integration tests with a real temp GNUPGHOME -- gpg required,
     SHA-1 certification tests skip if the local gpg refuses to emit them.
"""

import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO / "tools" / "resign-modern-hash.py"


def _load_script():
    spec = importlib.util.spec_from_file_location("resign_modern_hash", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


resign = _load_script()


def _run(monkeypatch, capsys, *args, gnupghome=None, expect_exit):
    """Invoke main() with patched argv; optionally override GNUPGHOME."""
    monkeypatch.setattr("sys.argv", ["resign-modern-hash.py", *args])
    if gnupghome is not None:
        monkeypatch.setenv("GNUPGHOME", str(gnupghome))
    with pytest.raises(SystemExit) as exc:
        resign.main()
    captured = capsys.readouterr()
    assert exc.value.code == expect_exit, (
        "expected exit %s, got %s\nstdout:\n%s\nstderr:\n%s"
        % (expect_exit, exc.value.code, captured.out, captured.err)
    )
    return captured


# ---------------------------------------------------------------------------
# 1. Pure unit tests -- no gpg required
# ---------------------------------------------------------------------------


class TestUnescape:
    def test_colon(self):
        assert resign._unescape_uid(r"foo\x3abar") == "foo:bar"

    def test_backslash(self):
        assert resign._unescape_uid(r"foo\\bar") == "foo\\bar"

    def test_newline(self):
        assert resign._unescape_uid(r"foo\nbar") == "foo\nbar"

    def test_plain_string_unchanged(self):
        uid = "Alice Example <alice@example.org>"
        assert resign._unescape_uid(uid) == uid

    def test_real_world_colons_uid(self):
        raw = r"Andrew Grimberg (Deprecated by KeyID\x3a 3360FFB703A9DA1F)"
        assert resign._unescape_uid(raw) == (
            "Andrew Grimberg (Deprecated by KeyID: 3360FFB703A9DA1F)"
        )


class TestParseKeyringSigs:
    """_parse_keyring_sigs() on synthetic --with-colons --list-sigs output."""

    SIGNER_KID = "DDDD4444EEEE5555"
    SIGNER_FPR = "AAAA1111BBBB2222CCCC3333" + "DDDD4444EEEE5555"
    TARGET_KID = "4444DDDD5555EEEE"
    TARGET_FPR = "1111AAAA2222BBBB3333CCCC" + "4444DDDD5555EEEE"

    def _two_key_colons(
        self, uid_validity="u", sig_hash=10, sig_class="13x", pub_validity="u"
    ):
        """Minimal two-key colons output: certifier + target with one certifier sig."""
        return (
            f"pub:u:255:22:{self.SIGNER_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.SIGNER_FPR}:\n"
            "uid:u::::1700000000::A::Certifier <c@example.com>::::::::::0:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Certifier:13x::{self.SIGNER_FPR}:::10:\n"
            f"pub:{pub_validity}:255:22:{self.TARGET_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.TARGET_FPR}:\n"
            f"uid:{uid_validity}::::1700000000::B::Target <t@example.com>::::::::::0:\n"
            f"sig:::22:{self.TARGET_KID}:1700000000::::Target:13x::{self.TARGET_FPR}:::10:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Target:{sig_class}::{self.SIGNER_FPR}:::{sig_hash}:\n"
        )

    def test_parses_two_keys(self):
        entries = resign._parse_keyring_sigs(self._two_key_colons())
        assert len(entries) == 2

    def test_primary_fpr_and_keyid(self):
        entries = resign._parse_keyring_sigs(self._two_key_colons())
        target = next(e for e in entries if e["primary_fpr"] == self.TARGET_FPR)
        assert target["primary_keyid"] == self.TARGET_KID

    def test_primary_uid_label(self):
        entries = resign._parse_keyring_sigs(self._two_key_colons())
        target = next(e for e in entries if e["primary_fpr"] == self.TARGET_FPR)
        assert target["primary_uid"] == "Target <t@example.com>"

    def test_uid_sigs_collected(self):
        entries = resign._parse_keyring_sigs(self._two_key_colons())
        target = next(e for e in entries if e["primary_fpr"] == self.TARGET_FPR)
        # Two sigs: self-sig + certifier sig.
        assert len(target["uids"][0]["sigs"]) == 2

    def test_certifier_sig_hash_id(self):
        entries = resign._parse_keyring_sigs(self._two_key_colons(sig_hash=2))
        target = next(e for e in entries if e["primary_fpr"] == self.TARGET_FPR)
        certifier_sig = next(
            s for s in target["uids"][0]["sigs"] if s["issuer_keyid"] == self.SIGNER_KID
        )
        assert certifier_sig["hash_id"] == 2

    def test_uid_colon_unescaped(self):
        raw = (
            f"pub:u:255:22:{self.SIGNER_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.SIGNER_FPR}:\n"
            r"uid:u::::1700000000::A::Weird\x3aUser <w@example.com>::::::::::0:"
            "\n"
        )
        entries = resign._parse_keyring_sigs(raw)
        assert entries[0]["primary_uid"] == "Weird:User <w@example.com>"

    def test_subkey_sigs_ignored(self):
        # Subkey binding sigs must not bleed into the UID sig list.
        raw = (
            f"pub:u:255:22:{self.SIGNER_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.SIGNER_FPR}:\n"
            "uid:u::::1700000000::A::Target <t@example.com>::::::::::0:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Target:13x::{self.SIGNER_FPR}:::10:\n"
            "sub:u:255:18:0000111122223333:1700000000::::::e:::::cv25519::\n"
            "fpr:::::::::AAAA000011112222333344445555666677778888:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Target:18x::{self.SIGNER_FPR}:::10:\n"
        )
        entries = resign._parse_keyring_sigs(raw)
        assert len(entries[0]["uids"][0]["sigs"]) == 1


class TestClassifyUidCert:
    SIGNER_KID = "DDDD4444EEEE5555"

    def _uid(self, validity="u", sigs=None):
        return {
            "label": "Test <t@example.com>",
            "validity": validity,
            "is_attr": False,
            "sigs": sigs or [],
        }

    def _sig(self, hash_id, sig_class="13x", issuer=None, created=1700000000):
        return {
            "issuer_keyid": issuer or self.SIGNER_KID,
            "created": created,
            "sig_class": sig_class,
            "hash_id": hash_id,
        }

    def test_unsigned(self):
        status, sig, level = resign._classify_uid_cert(self._uid(), self.SIGNER_KID)
        assert status == "unsigned"

    def test_strong_exportable(self):
        status, sig, level = resign._classify_uid_cert(
            self._uid(sigs=[self._sig(10, "13x")]), self.SIGNER_KID
        )
        assert status == "strong"
        assert level == 3

    def test_weak_exportable_sha1(self):
        status, sig, level = resign._classify_uid_cert(
            self._uid(sigs=[self._sig(2, "13x")]), self.SIGNER_KID
        )
        assert status == "weak_exportable"
        assert level == 3

    def test_weak_local_sha1(self):
        status, sig, level = resign._classify_uid_cert(
            self._uid(sigs=[self._sig(2, "13")]), self.SIGNER_KID
        )
        assert status == "weak_local"

    def test_revocation_supersedes_old_weak_sig(self):
        status, sig, level = resign._classify_uid_cert(
            self._uid(
                sigs=[
                    self._sig(2, "13x", created=1000),  # old SHA-1 cert
                    self._sig(0, "30x", created=2000),  # newer revocation
                ]
            ),
            self.SIGNER_KID,
        )
        assert status == "revoked_by_issuer"

    def test_newer_weak_sig_beats_old_revocation(self):
        # Edge case: revocation was undone by re-signing later.
        status, sig, level = resign._classify_uid_cert(
            self._uid(
                sigs=[
                    self._sig(0, "30x", created=1000),
                    self._sig(2, "13x", created=2000),
                ]
            ),
            self.SIGNER_KID,
        )
        assert status == "weak_exportable"

    def test_skipped_revoked_uid(self):
        status, sig, level = resign._classify_uid_cert(
            self._uid(validity="r", sigs=[self._sig(2)]), self.SIGNER_KID
        )
        assert status == "skipped_revoked"

    def test_skipped_expired_uid(self):
        status, sig, level = resign._classify_uid_cert(
            self._uid(validity="e", sigs=[self._sig(2)]), self.SIGNER_KID
        )
        assert status == "skipped_expired"

    def test_sig_from_other_issuer_ignored(self):
        status, sig, level = resign._classify_uid_cert(
            self._uid(sigs=[self._sig(2, issuer="FFFF0000FFFF0000")]),
            self.SIGNER_KID,
        )
        assert status == "unsigned"

    def test_level_casual(self):
        status, sig, level = resign._classify_uid_cert(
            self._uid(sigs=[self._sig(2, "12x")]), self.SIGNER_KID
        )
        assert level == 2

    def test_level_generic(self):
        status, sig, level = resign._classify_uid_cert(
            self._uid(sigs=[self._sig(2, "10x")]), self.SIGNER_KID
        )
        assert level == 0

    # Binding-hash checks (primary_keyid provided) -----------------------

    PRIMARY_KID = "1111AAAA2222BBBB"

    def _self_sig(self, hash_id, created=1700000000):
        """A self-sig from the target key's own primary key."""
        return self._sig(hash_id, "13x", issuer=self.PRIMARY_KID, created=created)

    def test_weak_binding_skipped(self):
        # SHA-1 self-sig on the UID → skip regardless of our cert's hash.
        uid = self._uid(
            sigs=[
                self._self_sig(2),  # SHA-1 self-sig
                self._sig(2, "13x"),  # our weak cert
            ]
        )
        status, _, _ = resign._classify_uid_cert(uid, self.SIGNER_KID, self.PRIMARY_KID)
        assert status == "skipped_weak_binding"

    def test_modern_binding_not_skipped(self):
        # SHA-512 self-sig → proceed to normal cert classification.
        uid = self._uid(
            sigs=[
                self._self_sig(10),  # SHA-512 self-sig
                self._sig(2, "13x"),  # our weak cert
            ]
        )
        status, _, _ = resign._classify_uid_cert(uid, self.SIGNER_KID, self.PRIMARY_KID)
        assert status == "weak_exportable"

    def test_no_self_sig_not_skipped(self):
        # Can't find a self-sig → don't block; let the cert analysis proceed.
        uid = self._uid(sigs=[self._sig(2, "13x")])
        status, _, _ = resign._classify_uid_cert(uid, self.SIGNER_KID, self.PRIMARY_KID)
        assert status == "weak_exportable"

    def test_latest_self_sig_wins(self):
        # Old SHA-1 self-sig superseded by newer SHA-512 one → modern.
        uid = self._uid(
            sigs=[
                self._self_sig(2, created=1000),  # old SHA-1 self-sig
                self._self_sig(10, created=2000),  # newer SHA-512 self-sig
                self._sig(2, "13x"),
            ]
        )
        status, _, _ = resign._classify_uid_cert(uid, self.SIGNER_KID, self.PRIMARY_KID)
        assert status == "weak_exportable"

    def test_primary_keyid_none_skips_binding_check(self):
        # No primary_keyid provided → binding check is bypassed entirely.
        uid = self._uid(
            sigs=[
                self._self_sig(2),  # would fail binding check
                self._sig(2, "13x"),
            ]
        )
        status, _, _ = resign._classify_uid_cert(uid, self.SIGNER_KID)
        assert status == "weak_exportable"


class TestAnalyzeKeyCerts:
    SIGNER_KID = "DDDD4444EEEE5555"

    def _uid(self, label, validity="u", sigs=None):
        return {
            "label": label,
            "validity": validity,
            "is_attr": False,
            "sigs": sigs or [],
        }

    def _sig(self, hash_id, sig_class="13x", created=1700000000):
        return {
            "issuer_keyid": self.SIGNER_KID,
            "created": created,
            "sig_class": sig_class,
            "hash_id": hash_id,
        }

    def _entry(self, uids):
        return {
            "primary_fpr": "A" * 40,
            "primary_keyid": "A" * 16,
            "primary_uid": uids[0]["label"] if uids else "",
            "uids": uids,
        }

    def test_whole_key_form_when_all_uids_weak(self):
        entry = self._entry(
            [
                self._uid("A <a@x.com>", sigs=[self._sig(2)]),
                self._uid("B <b@x.com>", sigs=[self._sig(2)]),
            ]
        )
        a = resign._analyze_key_certs(entry, self.SIGNER_KID)
        assert a["use_whole_key_exportable"] is True

    def test_per_uid_form_when_subset_signed(self):
        entry = self._entry(
            [
                self._uid("A <a@x.com>", sigs=[self._sig(2)]),
                self._uid("B <b@x.com>"),  # unsigned
            ]
        )
        a = resign._analyze_key_certs(entry, self.SIGNER_KID)
        assert a["use_whole_key_exportable"] is False
        assert a["weak_exportable_uids"] == ["A <a@x.com>"]

    def test_max_level_from_weak_sigs_only(self):
        # max_level should reflect the weak sigs, not strong sigs.
        entry = self._entry(
            [
                self._uid("A <a@x.com>", sigs=[self._sig(2, "10x")]),  # weak, level 0
                self._uid("B <b@x.com>", sigs=[self._sig(2, "13x")]),  # weak, level 3
                self._uid("C <c@x.com>", sigs=[self._sig(10, "13x")]),  # strong
            ]
        )
        a = resign._analyze_key_certs(entry, self.SIGNER_KID)
        assert a["max_level"] == 3

    def test_strong_uid_not_in_weak_list(self):
        entry = self._entry([self._uid("A <a@x.com>", sigs=[self._sig(10)])])
        a = resign._analyze_key_certs(entry, self.SIGNER_KID)
        assert not a["has_weak"]
        assert a["any_signed"] is True

    def test_local_weak_not_in_exportable_list(self):
        entry = self._entry([self._uid("A <a@x.com>", sigs=[self._sig(2, "13")])])
        a = resign._analyze_key_certs(entry, self.SIGNER_KID)
        assert not a["has_weak_exportable"]
        assert a["has_weak_local"] is True

    def test_revoked_uid_skipped_for_recipe(self):
        # A revoked UID must not appear in weak_exportable_uids.
        entry = self._entry(
            [
                self._uid("A <a@x.com>", validity="r", sigs=[self._sig(2)]),
            ]
        )
        a = resign._analyze_key_certs(entry, self.SIGNER_KID)
        assert not a["has_weak"]


class TestOrigSigDate:
    """Unit tests for _orig_sig_date()."""

    def _summary(self, status, created):
        sig = {"created": created, "hash_id": 2} if created is not None else None
        return {"status": status, "sig": sig}

    def test_single_weak_sig(self):
        analysis = {"uid_summaries": [self._summary("weak_exportable", 1335052800)]}
        # 1335052800 == 2012-04-22 UTC
        assert resign._orig_sig_date(analysis) == "2012-04-22"

    def test_earliest_of_multiple_weak_sigs(self):
        analysis = {
            "uid_summaries": [
                self._summary("weak_exportable", 1400000000),  # later
                self._summary("weak_exportable", 1335052800),  # earlier
            ]
        }
        assert resign._orig_sig_date(analysis) == "2012-04-22"

    def test_no_weak_sigs_returns_none(self):
        analysis = {"uid_summaries": [self._summary("strong", 1335052800)]}
        assert resign._orig_sig_date(analysis) is None

    def test_weak_local_also_counted(self):
        analysis = {"uid_summaries": [self._summary("weak_local", 1335052800)]}
        assert resign._orig_sig_date(analysis) == "2012-04-22"

    def test_sig_none_skipped(self):
        # A weak-status entry with sig=None must not crash.
        analysis = {
            "uid_summaries": [
                {"status": "weak_exportable", "sig": None},
                self._summary("weak_exportable", 1335052800),
            ]
        }
        assert resign._orig_sig_date(analysis) == "2012-04-22"


class TestRecipeArgs:
    FPR = "AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555"

    def _entry(self):
        return {
            "primary_fpr": self.FPR,
            "primary_keyid": self.FPR[-16:],
            "primary_uid": "Test",
            "uids": [],
        }

    def _analysis(
        self,
        weak_exp=None,
        weak_local=None,
        max_level=3,
        whole_exp=False,
        whole_local=False,
    ):
        we = weak_exp or []
        wl = weak_local or []
        return {
            "has_weak_exportable": bool(we),
            "has_weak_local": bool(wl),
            "max_level": max_level,
            "weak_exportable_uids": we,
            "weak_local_uids": wl,
            "use_whole_key_exportable": whole_exp,
            "use_whole_key_local": whole_local,
        }

    def test_force_sign_key_always_present(self):
        cmds = list(
            resign._recipe_args(
                self._entry(), self._analysis(weak_exp=["uid1"], whole_exp=True), False
            )
        )
        assert len(cmds) == 1
        args, _ = cmds[0]
        assert "--force-sign-key" in args

    def test_cert_digest_algo_sha512(self):
        args, _ = list(
            resign._recipe_args(
                self._entry(), self._analysis(weak_exp=["uid1"], whole_exp=True), False
            )
        )[0]
        idx = args.index("--cert-digest-algo")
        assert args[idx + 1] == "SHA512"

    def test_default_cert_level_preserved(self):
        args, _ = list(
            resign._recipe_args(
                self._entry(),
                self._analysis(weak_exp=["uid1"], max_level=2, whole_exp=True),
                False,
            )
        )[0]
        idx = args.index("--default-cert-level")
        assert args[idx + 1] == "2"

    def test_whole_key_form_no_uid_args(self):
        args, _ = list(
            resign._recipe_args(
                self._entry(), self._analysis(weak_exp=["uid1"], whole_exp=True), False
            )
        )[0]
        assert self.FPR.upper() == args[-1]

    def test_per_uid_form_lists_uids(self):
        uids = ["Alice <a@x.com>", "Bob <b@x.com>"]
        args, _ = list(
            resign._recipe_args(
                self._entry(), self._analysis(weak_exp=uids, whole_exp=False), False
            )
        )[0]
        assert "Alice <a@x.com>" in args
        assert "Bob <b@x.com>" in args

    def test_local_sig_uses_quick_lsign_key(self):
        cmds = list(
            resign._recipe_args(
                self._entry(),
                self._analysis(weak_local=["uid1"], whole_local=True),
                include_local=True,
            )
        )
        assert len(cmds) == 1
        args, is_local = cmds[0]
        assert "--quick-lsign-key" in args
        assert is_local

    def test_local_sig_excluded_without_flag(self):
        cmds = list(
            resign._recipe_args(
                self._entry(), self._analysis(weak_local=["uid1"]), include_local=False
            )
        )
        assert len(cmds) == 0

    def test_exportable_and_local_yield_two_commands(self):
        cmds = list(
            resign._recipe_args(
                self._entry(),
                self._analysis(
                    weak_exp=["uid1"],
                    weak_local=["uid2"],
                    whole_exp=True,
                    whole_local=True,
                ),
                include_local=True,
            )
        )
        assert len(cmds) == 2
        kinds = {is_local for _, is_local in cmds}
        assert kinds == {True, False}


class TestSkipDeadKeys:
    """main() must skip keys whose primary key is revoked, expired, or invalid.

    These tests monkeypatch _gpg_bin, _find_signer, and _run_gpg so that
    no real gpg binary is needed -- they exercise the full main() dispatch
    loop with a synthetic two-key colons fixture.
    """

    SIGNER_KID = "DDDD4444EEEE5555"
    SIGNER_FPR = "AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555"
    TARGET_KID = "4444DDDD5555EEEE"
    TARGET_FPR = "1111AAAA2222BBBB3333CCCC4444DDDD5555EEEE"

    def _colons(self, pub_validity="u"):
        """Two-key keyring with a SHA-1 cert from signer on target.

        pub_validity controls the target pub record's validity field (field[1]).
        sig hash_id=2 (SHA-1) makes the cert appear weak when pub_validity="u".
        """
        return (
            f"pub:u:255:22:{self.SIGNER_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.SIGNER_FPR}:\n"
            "uid:u::::1700000000::A::Certifier <c@example.com>::::::::::0:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Certifier:13x::{self.SIGNER_FPR}:::10:\n"
            f"pub:{pub_validity}:255:22:{self.TARGET_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.TARGET_FPR}:\n"
            "uid:u::::1700000000::B::Target <t@example.com>::::::::::0:\n"
            f"sig:::22:{self.TARGET_KID}:1700000000::::Target:13x::{self.TARGET_FPR}:::10:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Target:13x::{self.SIGNER_FPR}:::2:\n"
        ).encode()

    def _patch(self, monkeypatch, pub_validity):
        """Wire up mocks for _gpg_bin, _find_signer, and _run_gpg."""
        monkeypatch.setattr(resign, "_gpg_bin", lambda: "/usr/bin/gpg")
        monkeypatch.setattr(
            resign,
            "_find_signer",
            lambda *a, **kw: self.SIGNER_FPR,
        )
        fake = subprocess.CompletedProcess(
            [], 0, stdout=self._colons(pub_validity), stderr=b""
        )
        monkeypatch.setattr(resign, "_run_gpg", lambda *a, **kw: fake)

    def test_revoked_primary_key_skipped(self, monkeypatch, capsys):
        self._patch(monkeypatch, "r")
        out = _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=0)
        assert "[SKIP]" in out.out
        assert "revoked" in out.out
        assert "[WEAK]" not in out.out

    def test_expired_primary_key_skipped(self, monkeypatch, capsys):
        self._patch(monkeypatch, "e")
        out = _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=0)
        assert "[SKIP]" in out.out
        assert "expired" in out.out
        assert "[WEAK]" not in out.out

    def test_invalid_primary_key_skipped(self, monkeypatch, capsys):
        self._patch(monkeypatch, "i")
        out = _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=0)
        assert "[SKIP]" in out.out
        assert "invalid" in out.out
        assert "[WEAK]" not in out.out

    def test_active_weak_key_still_flagged(self, monkeypatch, capsys):
        # Sanity: a live key ("u" = ultimate trust) with a SHA-1 cert
        # must still appear as [WEAK], not be silently dropped.
        self._patch(monkeypatch, "u")
        out = _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=1)
        assert "[WEAK]" in out.out
        assert "[SKIP]" not in out.out

    def test_dead_key_not_in_recipe(self, monkeypatch, capsys):
        # A revoked target key must not generate a recipe line even if
        # the signer has a weak cert on it.
        self._patch(monkeypatch, "r")
        out = _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=0)
        assert "--quick-sign-key" not in out.out


class TestKeyStrengthSkip:
    """Unit tests for _key_strength_skip() -- no gpg needed."""

    def _entry(self, algo, bits):
        return {"primary_algo": algo, "primary_bits": bits}

    # RSA ----------------------------------------------------------------
    def test_rsa_2048_accepted(self):
        assert resign._key_strength_skip(self._entry(1, 2048)) is None

    def test_rsa_4096_accepted(self):
        assert resign._key_strength_skip(self._entry(1, 4096)) is None

    def test_rsa_1024_rejected(self):
        reason = resign._key_strength_skip(self._entry(1, 1024))
        assert reason is not None
        assert "1024" in reason

    def test_rsa_512_rejected(self):
        reason = resign._key_strength_skip(self._entry(1, 512))
        assert reason is not None

    def test_rsa_sign_only_variant(self):
        # algo=3 is RSA sign-only; same threshold applies.
        assert resign._key_strength_skip(self._entry(3, 1024)) is not None
        assert resign._key_strength_skip(self._entry(3, 2048)) is None

    # DSA / Elgamal ------------------------------------------------------
    def test_dsa_always_rejected(self):
        reason = resign._key_strength_skip(self._entry(17, 3072))
        assert reason is not None
        assert "DSA" in reason

    def test_elgamal_always_rejected(self):
        reason = resign._key_strength_skip(self._entry(16, 3072))
        assert reason is not None

    # Modern ECC ---------------------------------------------------------
    def test_ecdsa_accepted(self):
        # algo=19, bits=0 (ECC keys report 0 in gpg colons)
        assert resign._key_strength_skip(self._entry(19, 0)) is None

    def test_eddsa_accepted(self):
        # algo=22 (EdDSA / Ed25519)
        assert resign._key_strength_skip(self._entry(22, 255)) is None

    def test_ecdh_accepted(self):
        # algo=18 (ECDH)
        assert resign._key_strength_skip(self._entry(18, 0)) is None

    def test_unknown_algo_accepted(self):
        # Don't block future/unknown algorithms we've never seen.
        assert resign._key_strength_skip(self._entry(99, 0)) is None


class TestSkipWeakKeys:
    """main() must skip keys with legacy/sub-threshold algorithms.

    Uses the same monkeypatching approach as TestSkipDeadKeys.
    """

    SIGNER_KID = "DDDD4444EEEE5555"
    SIGNER_FPR = "AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555"
    TARGET_KID = "4444DDDD5555EEEE"
    TARGET_FPR = "1111AAAA2222BBBB3333CCCC4444DDDD5555EEEE"

    def _colons(self, algo, bits):
        """Two-key colons with the target pub using the given algo/bits."""
        return (
            f"pub:u:255:22:{self.SIGNER_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.SIGNER_FPR}:\n"
            "uid:u::::1700000000::A::Certifier <c@example.com>::::::::::0:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Certifier:13x::{self.SIGNER_FPR}:::10:\n"
            f"pub:u:{bits}:{algo}:{self.TARGET_KID}:1700000000:::-:::scESC::::::::\n"
            f"fpr:::::::::{self.TARGET_FPR}:\n"
            "uid:u::::1700000000::B::Target <t@example.com>::::::::::0:\n"
            f"sig:::22:{self.TARGET_KID}:1700000000::::Target:13x::{self.TARGET_FPR}:::10:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Target:13x::{self.SIGNER_FPR}:::2:\n"
        ).encode()

    def _patch(self, monkeypatch, algo, bits):
        monkeypatch.setattr(resign, "_gpg_bin", lambda: "/usr/bin/gpg")
        monkeypatch.setattr(resign, "_find_signer", lambda *a, **kw: self.SIGNER_FPR)
        fake = subprocess.CompletedProcess(
            [], 0, stdout=self._colons(algo, bits), stderr=b""
        )
        monkeypatch.setattr(resign, "_run_gpg", lambda *a, **kw: fake)

    def test_dsa_key_skipped(self, monkeypatch, capsys):
        self._patch(monkeypatch, algo=17, bits=3072)
        out = _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=0)
        assert "[SKIP]" in out.out
        assert "DSA" in out.out
        assert "[WEAK]" not in out.out

    def test_rsa1024_key_skipped(self, monkeypatch, capsys):
        self._patch(monkeypatch, algo=1, bits=1024)
        out = _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=0)
        assert "[SKIP]" in out.out
        assert "1024" in out.out
        assert "[WEAK]" not in out.out

    def test_rsa2048_key_not_skipped(self, monkeypatch, capsys):
        self._patch(monkeypatch, algo=1, bits=2048)
        out = _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=1)
        assert "[WEAK]" in out.out
        assert "[SKIP]" not in out.out

    def test_weak_key_not_in_recipe(self, monkeypatch, capsys):
        self._patch(monkeypatch, algo=17, bits=1024)
        out = _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=0)
        assert "--quick-sign-key" not in out.out


class TestSkipWeakBinding:
    """UIDs whose self-binding uses a weak hash must be excluded from the recipe.

    Monkeypatches main() plumbing like TestSkipDeadKeys / TestSkipWeakKeys.
    The colons fixture has two variants:
      - weak_self_sig=True:  target UID self-sig uses SHA-1 (hash_id=2)
      - weak_self_sig=False: target UID self-sig uses SHA-512 (hash_id=10)
    In both cases our certifier's sig on that UID also uses SHA-1.
    """

    SIGNER_KID = "DDDD4444EEEE5555"
    SIGNER_FPR = "AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555"
    TARGET_KID = "4444DDDD5555EEEE"
    TARGET_FPR = "1111AAAA2222BBBB3333CCCC4444DDDD5555EEEE"

    def _colons(self, self_sig_hash):
        """Two-key colons; self_sig_hash controls the target UID's self-sig hash."""
        return (
            f"pub:u:255:22:{self.SIGNER_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.SIGNER_FPR}:\n"
            "uid:u::::1700000000::A::Certifier <c@example.com>::::::::::0:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Certifier:13x::{self.SIGNER_FPR}:::10:\n"
            f"pub:u:255:22:{self.TARGET_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.TARGET_FPR}:\n"
            "uid:u::::1700000000::B::Target <t@example.com>::::::::::0:\n"
            # self-sig from the target key owner (hash controlled by test)
            f"sig:::22:{self.TARGET_KID}:1700000000::::Target:13x::{self.TARGET_FPR}:::{self_sig_hash}:\n"
            # certifier's sig -- always SHA-1 (hash_id=2)
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Target:13x::{self.SIGNER_FPR}:::2:\n"
        ).encode()

    def _patch(self, monkeypatch, self_sig_hash):
        monkeypatch.setattr(resign, "_gpg_bin", lambda: "/usr/bin/gpg")
        monkeypatch.setattr(resign, "_find_signer", lambda *a, **kw: self.SIGNER_FPR)
        fake = subprocess.CompletedProcess(
            [], 0, stdout=self._colons(self_sig_hash), stderr=b""
        )
        monkeypatch.setattr(resign, "_run_gpg", lambda *a, **kw: fake)

    def test_sha1_self_sig_excluded_from_recipe(self, monkeypatch, capsys):
        # Target UID has a SHA-1 self-binding → no recipe line.
        self._patch(monkeypatch, self_sig_hash=2)
        out = _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=0)
        assert "--quick-sign-key" not in out.out

    def test_modern_self_sig_included_in_recipe(self, monkeypatch, capsys):
        # Target UID has a SHA-512 self-binding → recipe emitted.
        self._patch(monkeypatch, self_sig_hash=10)
        out = _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=1)
        assert "--quick-sign-key" in out.out
        assert "--force-sign-key" in out.out

    def test_sha1_self_sig_key_exits_zero(self, monkeypatch, capsys):
        # Nothing actionable → exit 0, not 1.
        self._patch(monkeypatch, self_sig_hash=2)
        _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=0)

    def test_partial_uid_binding_mixed(self, monkeypatch, capsys):
        """Two UIDs: one with modern binding, one with SHA-1 binding.

        Recipe must include only the modern-bound UID, using per-UID form.
        """
        colons = (
            f"pub:u:255:22:{self.SIGNER_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.SIGNER_FPR}:\n"
            "uid:u::::1700000000::A::Certifier <c@example.com>::::::::::0:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Certifier:13x::{self.SIGNER_FPR}:::10:\n"
            f"pub:u:255:22:{self.TARGET_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.TARGET_FPR}:\n"
            # UID 1: modern self-sig (SHA-512), weak certifier sig (SHA-1)
            "uid:u::::1700000000::B::ModernUID <m@example.com>::::::::::0:\n"
            f"sig:::22:{self.TARGET_KID}:1700000000::::Target:13x::{self.TARGET_FPR}:::10:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Target:13x::{self.SIGNER_FPR}:::2:\n"
            # UID 2: SHA-1 self-sig, weak certifier sig (SHA-1)
            "uid:u::::1700000000::C::WeakUID <w@example.com>::::::::::0:\n"
            f"sig:::22:{self.TARGET_KID}:1700000000::::Target:13x::{self.TARGET_FPR}:::2:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Target:13x::{self.SIGNER_FPR}:::2:\n"
        ).encode()

        monkeypatch.setattr(resign, "_gpg_bin", lambda: "/usr/bin/gpg")
        monkeypatch.setattr(resign, "_find_signer", lambda *a, **kw: self.SIGNER_FPR)
        fake = subprocess.CompletedProcess([], 0, stdout=colons, stderr=b"")
        monkeypatch.setattr(resign, "_run_gpg", lambda *a, **kw: fake)

        out = _run(monkeypatch, capsys, "--signer", self.SIGNER_FPR, expect_exit=1)
        assert "ModernUID" in out.out
        assert "WeakUID" not in out.out
        # per-UID form (not whole-key) since only one of two UIDs is being signed
        assert "ModernUID <m@example.com>" in out.out
        assert "--quick-sign-key" in out.out


class TestBatchFile:
    """_write_batch_file() and --batch-file integration tests."""

    SIGNER_KID = "DDDD4444EEEE5555"
    SIGNER_FPR = "AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555"
    TARGET_KID = "4444DDDD5555EEEE"
    TARGET_FPR = "1111AAAA2222BBBB3333CCCC4444DDDD5555EEEE"

    def _colons(self):
        """Two-key ring with one SHA-1 certifier sig on the target."""
        return (
            f"pub:u:255:22:{self.SIGNER_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.SIGNER_FPR}:\n"
            "uid:u::::1700000000::A::Certifier <c@example.com>::::::::::0:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Certifier:13x::{self.SIGNER_FPR}:::10:\n"
            f"pub:u:255:22:{self.TARGET_KID}:1700000000:::-:::scESC:::::ed25519:::0:\n"
            f"fpr:::::::::{self.TARGET_FPR}:\n"
            "uid:u::::1700000000::B::Target <t@example.com>::::::::::0:\n"
            f"sig:::22:{self.TARGET_KID}:1700000000::::Target:13x::{self.TARGET_FPR}:::10:\n"
            f"sig:::22:{self.SIGNER_KID}:1700000000::::Target:13x::{self.SIGNER_FPR}:::2:\n"
        ).encode()

    def _patch(self, monkeypatch):
        monkeypatch.setattr(resign, "_gpg_bin", lambda: "/usr/bin/gpg")
        monkeypatch.setattr(resign, "_find_signer", lambda *a, **kw: self.SIGNER_FPR)
        fake = subprocess.CompletedProcess([], 0, stdout=self._colons(), stderr=b"")
        monkeypatch.setattr(resign, "_run_gpg", lambda *a, **kw: fake)

    def test_batch_file_created(self, monkeypatch, capsys, tmp_path):
        self._patch(monkeypatch)
        batch = tmp_path / "resign.sh"
        _run(
            monkeypatch,
            capsys,
            "--signer",
            self.SIGNER_FPR,
            "--batch-file",
            str(batch),
            expect_exit=1,
        )
        assert batch.exists()

    def test_batch_file_has_shebang(self, monkeypatch, capsys, tmp_path):
        self._patch(monkeypatch)
        batch = tmp_path / "resign.sh"
        _run(
            monkeypatch,
            capsys,
            "--signer",
            self.SIGNER_FPR,
            "--batch-file",
            str(batch),
            expect_exit=1,
        )
        content = batch.read_text()
        assert content.startswith("#!/bin/sh")

    def test_batch_file_contains_gpg_command(self, monkeypatch, capsys, tmp_path):
        self._patch(monkeypatch)
        batch = tmp_path / "resign.sh"
        _run(
            monkeypatch,
            capsys,
            "--signer",
            self.SIGNER_FPR,
            "--batch-file",
            str(batch),
            expect_exit=1,
        )
        content = batch.read_text()
        assert "--quick-sign-key" in content
        assert "--force-sign-key" in content
        assert self.TARGET_FPR.upper() in content.upper()

    def test_batch_file_has_uid_comment(self, monkeypatch, capsys, tmp_path):
        self._patch(monkeypatch)
        batch = tmp_path / "resign.sh"
        _run(
            monkeypatch,
            capsys,
            "--signer",
            self.SIGNER_FPR,
            "--batch-file",
            str(batch),
            expect_exit=1,
        )
        content = batch.read_text()
        import re as _re

        assert _re.search(r"# .+, originally signed on \d{4}-\d{2}-\d{2}", content)

    def test_batch_file_ends_with_export(self, monkeypatch, capsys, tmp_path):
        self._patch(monkeypatch)
        batch = tmp_path / "resign.sh"
        _run(
            monkeypatch,
            capsys,
            "--signer",
            self.SIGNER_FPR,
            "--batch-file",
            str(batch),
            expect_exit=1,
        )
        content = batch.read_text()
        assert "gpg --armor --export" in content
        # Only the recipe FPRs, not every key in the keyring.
        assert self.TARGET_FPR.upper() in content.upper()
        assert self.SIGNER_FPR.upper() not in content.upper().split("EXPORT")[1]

    def test_batch_asc_name_derived_from_sh(self, monkeypatch, capsys, tmp_path):
        self._patch(monkeypatch)
        batch = tmp_path / "myresign.sh"
        _run(
            monkeypatch,
            capsys,
            "--signer",
            self.SIGNER_FPR,
            "--batch-file",
            str(batch),
            expect_exit=1,
        )
        content = batch.read_text()
        assert "myresign.asc" in content

    def test_execute_and_batch_file_conflict(self, monkeypatch, capsys, tmp_path):
        self._patch(monkeypatch)
        out = _run(
            monkeypatch,
            capsys,
            "--signer",
            self.SIGNER_FPR,
            "--batch-file",
            str(tmp_path / "x.sh"),
            "--execute",
            expect_exit=2,
        )
        assert "mutually exclusive" in out.err

    def test_stdout_recipe_still_printed(self, monkeypatch, capsys, tmp_path):
        # --batch-file must not suppress the normal stdout recipe.
        self._patch(monkeypatch)
        batch = tmp_path / "resign.sh"
        out = _run(
            monkeypatch,
            capsys,
            "--signer",
            self.SIGNER_FPR,
            "--batch-file",
            str(batch),
            expect_exit=1,
        )
        assert "--quick-sign-key" in out.out


# ---------------------------------------------------------------------------
# 2. Argument-handling tests (gpg must be on PATH; no scan performed)
# ---------------------------------------------------------------------------


class TestArgHandling:
    def test_invalid_signer_fpr(self, monkeypatch, capsys, tmp_path):
        gnupghome = tmp_path / "g"
        gnupghome.mkdir(mode=0o700)
        out = _run(
            monkeypatch,
            capsys,
            "--signer",
            "not-a-fingerprint",
            gnupghome=gnupghome,
            expect_exit=2,
        )
        assert "invalid fingerprint" in out.err

    def test_invalid_target_fpr_short(self, monkeypatch, capsys):
        # Short key ID (16 hex) fails before any gpg call.
        out = _run(
            monkeypatch,
            capsys,
            "--target-fpr",
            "ABCDEF0123456789",
            expect_exit=2,
        )
        assert "invalid --target-fpr" in out.err
        assert "40/64-char" in out.err

    def test_no_secret_keys_dies(self, monkeypatch, capsys, tmp_path):
        gnupghome = tmp_path / "g"
        gnupghome.mkdir(mode=0o700)
        out = _run(monkeypatch, capsys, gnupghome=gnupghome, expect_exit=2)
        assert "no secret keys" in out.err


# ---------------------------------------------------------------------------
# 3. Integration tests (real temp GNUPGHOME; gpg required)
# ---------------------------------------------------------------------------


def _gpg_env(gnupghome):
    return {
        "GNUPGHOME": str(gnupghome),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    }


def _gen_key(gpg, gnupghome, uid):
    """Generate a key and return its fingerprint."""
    env = _gpg_env(gnupghome)
    subprocess.run(  # noqa: S603
        [
            gpg,
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-generate-key",
            uid,
            "default",
            "default",
            "1y",
        ],
        env=env,
        check=True,
        capture_output=True,
    )
    res = subprocess.run(  # noqa: S603
        [gpg, "--with-colons", "--list-keys", uid],
        env=env,
        check=True,
        capture_output=True,
    )
    for line in res.stdout.decode().splitlines():
        f = line.split(":")
        if f[0] == "fpr":
            return f[9]
    raise RuntimeError("no fpr for %s" % uid)


@pytest.fixture
def gpg_bin():
    gpg = shutil.which("gpg")
    if gpg is None:
        pytest.skip("gpg not available")
    return gpg


@pytest.fixture
def two_key_ring(tmp_path, gpg_bin):
    """Temp GNUPGHOME with a certifier key and a target key."""
    gpg = gpg_bin
    gnupghome = tmp_path / "gnupghome"
    gnupghome.mkdir(mode=0o700)
    certifier_fpr = _gen_key(gpg, gnupghome, "Certifier <certifier@test.invalid>")
    target_fpr = _gen_key(gpg, gnupghome, "Target <target@test.invalid>")
    return gnupghome, certifier_fpr, target_fpr


@pytest.fixture
def sha256_signed_ring(two_key_ring, gpg_bin):
    """two_key_ring with target signed by certifier using SHA256."""
    gnupghome, certifier_fpr, target_fpr = two_key_ring
    gpg = gpg_bin
    subprocess.run(  # noqa: S603
        [gpg, "--cert-digest-algo", "SHA256", "--quick-sign-key", target_fpr],
        env=_gpg_env(gnupghome),
        check=True,
        capture_output=True,
    )
    return gnupghome, certifier_fpr, target_fpr


@pytest.fixture
def sha1_signed_ring(two_key_ring, gpg_bin):
    """two_key_ring with target signed by certifier using SHA1.

    Modern gpg blocks SHA-1 third-party key signatures by default; the
    --allow-weak-key-signatures flag overrides that for test setup only.
    Skipped if even that flag doesn't work (shouldn't happen on any
    gpg >= 2.2 that still has the flag at all).
    """
    gnupghome, certifier_fpr, target_fpr = two_key_ring
    gpg = gpg_bin
    proc = subprocess.run(  # noqa: S603
        [
            gpg,
            "--allow-weak-key-signatures",
            "--cert-digest-algo",
            "SHA1",
            "--quick-sign-key",
            target_fpr,
        ],
        env=_gpg_env(gnupghome),
        capture_output=True,
    )
    if proc.returncode != 0:
        pytest.skip(
            "gpg on this system refuses to create SHA-1 certifications even with --allow-weak-key-signatures"
        )
    return gnupghome, certifier_fpr, target_fpr


class TestCleanRing:
    def test_exits_zero_when_all_strong(self, sha256_signed_ring, monkeypatch, capsys):
        gnupghome, certifier_fpr, _ = sha256_signed_ring
        out = _run(
            monkeypatch,
            capsys,
            "--signer",
            certifier_fpr,
            gnupghome=gnupghome,
            expect_exit=0,
        )
        assert "[ OK ]" in out.out
        assert "All your certifications" in out.out
        # All-OK says nothing about the signer's own key; point there.
        assert "rebind-modern-hash.py --fpr %s" % certifier_fpr.upper() in out.out

    def test_verify_exits_zero_when_all_strong(
        self, sha256_signed_ring, monkeypatch, capsys
    ):
        gnupghome, certifier_fpr, _ = sha256_signed_ring
        out = _run(
            monkeypatch,
            capsys,
            "--verify",
            "--signer",
            certifier_fpr,
            gnupghome=gnupghome,
            expect_exit=0,
        )
        assert "All your certifications" in out.out

    def test_no_recipe_when_clean(self, sha256_signed_ring, monkeypatch, capsys):
        gnupghome, certifier_fpr, _ = sha256_signed_ring
        out = _run(
            monkeypatch,
            capsys,
            "--signer",
            certifier_fpr,
            gnupghome=gnupghome,
            expect_exit=0,
        )
        assert "To re-sign" not in out.out


class TestSha1Detection:
    def test_sha1_cert_flagged_weak(self, sha1_signed_ring, monkeypatch, capsys):
        gnupghome, certifier_fpr, _ = sha1_signed_ring
        out = _run(
            monkeypatch,
            capsys,
            "--signer",
            certifier_fpr,
            gnupghome=gnupghome,
            expect_exit=1,
        )
        assert "[WEAK]" in out.out
        assert "SHA1" in out.out

    def test_sha1_recipe_contains_force_sign_and_sha512(
        self, sha1_signed_ring, monkeypatch, capsys
    ):
        gnupghome, certifier_fpr, target_fpr = sha1_signed_ring
        out = _run(
            monkeypatch,
            capsys,
            "--signer",
            certifier_fpr,
            gnupghome=gnupghome,
            expect_exit=1,
        )
        assert "--force-sign-key" in out.out
        assert "--cert-digest-algo SHA512" in out.out
        assert "--quick-sign-key" in out.out
        # Full target FPR must appear in the recipe.
        assert target_fpr.upper() in out.out.upper()

    def test_recipe_comment_has_uid_and_date(
        self, sha1_signed_ring, monkeypatch, capsys
    ):
        gnupghome, certifier_fpr, _ = sha1_signed_ring
        out = _run(
            monkeypatch,
            capsys,
            "--signer",
            certifier_fpr,
            gnupghome=gnupghome,
            expect_exit=1,
        )
        # A comment line immediately before the gpg command must include the
        # target's primary UID and an ISO date in "# ..., originally signed on YYYY-MM-DD" form.
        import re as _re

        assert _re.search(r"# .+, originally signed on \d{4}-\d{2}-\d{2}", out.out)

    def test_verify_exits_one_when_weak(self, sha1_signed_ring, monkeypatch, capsys):
        gnupghome, certifier_fpr, _ = sha1_signed_ring
        out = _run(
            monkeypatch,
            capsys,
            "--verify",
            "--signer",
            certifier_fpr,
            gnupghome=gnupghome,
            expect_exit=1,
        )
        assert "[WEAK]" in out.out
        assert "To re-sign" not in out.out  # recipe suppressed in --verify mode

    def test_target_fpr_filter_isolates_one_key(
        self, sha1_signed_ring, monkeypatch, capsys
    ):
        gnupghome, certifier_fpr, target_fpr = sha1_signed_ring
        out = _run(
            monkeypatch,
            capsys,
            "--signer",
            certifier_fpr,
            "--target-fpr",
            target_fpr,
            gnupghome=gnupghome,
            expect_exit=1,
        )
        # Only one key in output.
        assert out.out.count("[WEAK]") == 1
        assert target_fpr[-16:].upper() in out.out.upper()
