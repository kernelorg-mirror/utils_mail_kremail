# SPDX-License-Identifier: GPL-2.0-only

import sys

import pytest
from pysequoia import Cert

from kremail import cmd_chkcfg


def _write_config(base, list_fpr, list_secret):
    """Write a one-list kremail config with the given list key.

    The layout follows Documentation/examples/conf: the list's secret key
    in the base .pgpkeys/, public keys in the list's own .pgpkeys/.
    """
    admin = Cert.generate("Admin <admin@example.com>")
    listdir = base / "lists" / "testlist"
    (base / ".pgpkeys").mkdir(parents=True)
    (listdir / ".pgpkeys").mkdir(parents=True)
    (base / ".pgpkeys" / "list@example.com.asc").write_text(list_secret)
    (listdir / ".pgpkeys" / (admin.fingerprint + ".asc")).write_text(str(admin))
    (listdir / "list.yaml").write_text("subscribers: {}\n")
    (base / "kremail.yaml").write_text(
        "enabled: True\n"
        "use_smtp: False\n"
        "smime:\n"
        " enabled: False\n"
        "lists:\n"
        " testlist:\n"
        "  enabled: True\n"
        "  listaccount:\n"
        "   list@example.com:\n"
        "    name: testlist\n"
        "    fingerprint: %s\n"
        "  admins:\n"
        "   admin@example.com:\n"
        "    name: Admin\n"
        "    fingerprint: %s\n" % (list_fpr, admin.fingerprint)
    )
    return str(base / "kremail.yaml")


def _run_chkcfg(monkeypatch, capsys, *args):
    """Run kremail-chkcfg and return its stdout.

    chkcfg exits with 0 even when it disables a list, so also make sure
    nothing went wrong. A disabled list would hide the warning.
    """
    monkeypatch.setattr(sys, "argv", ["kremail-chkcfg", *args])
    with pytest.raises(SystemExit) as excinfo:
        cmd_chkcfg.main()
    out, err = capsys.readouterr()
    assert excinfo.value.code == 0, out
    assert "REMAIL:" not in err, err
    return out


class TestListKeyAEADWarning:
    """chkcfg must show the AEAD warning once, next to the list it is about.

    With many lists, a warning before or after the whole config dump
    can't be matched to a list, and is easy to miss.
    """

    @pytest.fixture(autouse=True)
    def _cwd(self, tmp_path, monkeypatch):
        # chkcfg changes into the config directory; restore it afterwards.
        monkeypatch.chdir(tmp_path)

    def test_warning_inside_list_block(
        self, tmp_path, monkeypatch, capsys, gpg_aead_list_key
    ):
        key = gpg_aead_list_key
        cfg = _write_config(tmp_path, key["fpr"], key["secret"])

        lines = _run_chkcfg(monkeypatch, capsys, cfg).splitlines()

        warnings = [i for i, line in enumerate(lines) if "advertises AEAD" in line]
        assert len(warnings) == 1
        fpr_line = next(
            i
            for i, line in enumerate(lines)
            if "fingerprint" in line and key["fpr"] in line
        )
        listaddrs_line = next(i for i, line in enumerate(lines) if "listaddrs:" in line)
        assert fpr_line < warnings[0] < listaddrs_line

    def test_quiet_mode_names_the_list(
        self, tmp_path, monkeypatch, capsys, gpg_aead_list_key
    ):
        """-q skips the config dump, so the warning must say which list."""
        key = gpg_aead_list_key
        cfg = _write_config(tmp_path, key["fpr"], key["secret"])

        out = _run_chkcfg(monkeypatch, capsys, "-q", cfg)

        assert out.count("advertises AEAD") == 1
        assert "testlist: OpenPGP list key %s advertises AEAD" % key["fpr"] in out

    @pytest.mark.parametrize("quiet", [False, True], ids=["full", "quiet"])
    def test_sequoia_list_key_no_warning(self, tmp_path, monkeypatch, capsys, quiet):
        cert = Cert.generate("List <list@example.com>")
        cfg = _write_config(tmp_path, cert.fingerprint, str(cert.secrets))

        args = ["-q", cfg] if quiet else [cfg]
        out = _run_chkcfg(monkeypatch, capsys, *args)

        assert "AEAD" not in out
        # Make sure the full run really reached the list.
        assert quiet or "list@example.com" in out
