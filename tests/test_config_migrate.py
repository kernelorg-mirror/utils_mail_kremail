# SPDX-License-Identifier: GPL-2.0-only

import importlib.util
import io
import os
import subprocess
import sys
from pathlib import Path

import pytest
from ruamel.yaml import YAML

REPO = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO / 'tools' / 'remail-config-migrate.py'


def _load_migrate():
    spec = importlib.util.spec_from_file_location(
        'remail_config_migrate', SCRIPT_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


migrate = _load_migrate()


def _yaml_load(text):
    return YAML().load(io.StringIO(text))


# --- Unit tests for migration helpers ---

class TestRenameGpgBlock:
    def test_renames_top_level(self):
        data = _yaml_load('gpg:\n  sign: True\n')
        migrate.rename_gpg_block(data, 'base')
        assert 'gpg' not in data
        assert data['openpgp']['sign'] is True

    def test_no_op_when_missing(self):
        data = _yaml_load('enabled: True\n')
        migrate.rename_gpg_block(data, 'base')
        assert 'openpgp' not in data
        assert data['enabled'] is True

    def test_drops_obsolete_within(self):
        data = _yaml_load(
            'gpg:\n'
            '  sign: True\n'
            '  always_trust: True\n'
            '  pgp_backend: gnupg\n'
            '  gpgbinary: gpg\n'
        )
        migrate.rename_gpg_block(data, 'base')
        block = data['openpgp']
        assert block['sign'] is True
        assert 'always_trust' not in block
        assert 'pgp_backend' not in block
        assert 'gpgbinary' not in block

    def test_handles_none_data(self):
        migrate.rename_gpg_block(None, 'base')  # must not raise


class TestDropObsoleteOpenPGP:
    def test_drops_all_three(self):
        block = _yaml_load(
            'sign: True\n'
            'always_trust: True\n'
            'pgp_backend: gnupg\n'
            'gpgbinary: gpg\n'
        )
        migrate.drop_obsolete_openpgp(block, 'openpgp')
        assert dict(block) == {'sign': True}

    def test_no_op_on_empty(self):
        migrate.drop_obsolete_openpgp(None, 'openpgp')  # must not raise
        empty = _yaml_load('sign: True\n')
        migrate.drop_obsolete_openpgp(empty, 'openpgp')
        assert empty['sign'] is True


class TestRenameAccounts:
    def test_renames_gpg_plain(self):
        accounts = _yaml_load(
            'a@x.com:\n  name: A\n  gpg_plain: True\n'
        )
        migrate.rename_accounts(accounts, 'admins')
        assert 'gpg_plain' not in accounts['a@x.com']
        assert accounts['a@x.com']['openpgp_plain'] is True

    def test_preserves_accounts_without_gpg_plain(self):
        accounts = _yaml_load(
            'a@x.com:\n  name: A\n  use_smime: True\n'
        )
        migrate.rename_accounts(accounts, 'admins')
        assert 'openpgp_plain' not in accounts['a@x.com']
        assert accounts['a@x.com']['use_smime'] is True

    def test_mixed_accounts(self):
        accounts = _yaml_load(
            'a@x.com:\n'
            '  name: A\n'
            '  gpg_plain: True\n'
            'b@x.com:\n'
            '  name: B\n'
        )
        migrate.rename_accounts(accounts, 'admins')
        assert accounts['a@x.com']['openpgp_plain'] is True
        assert 'openpgp_plain' not in accounts['b@x.com']

    def test_no_op_on_empty(self):
        migrate.rename_accounts(None, 'admins')  # must not raise
        migrate.rename_accounts({}, 'admins')

    def test_skips_non_dict_values(self):
        # Comment entries or accidentally-scalar values shouldn't crash.
        accounts = _yaml_load(
            'a@x.com:\n  name: A\n  gpg_plain: True\n'
            'b@x.com: notadict\n'
        )
        migrate.rename_accounts(accounts, 'admins')
        assert accounts['a@x.com']['openpgp_plain'] is True


class TestMigrateListBody:
    def test_renames_all_account_types(self):
        body = _yaml_load(
            'listaccount:\n'
            '  list@x.com:\n'
            '    name: L\n'
            '    gpg_plain: True\n'
            'admins:\n'
            '  admin@x.com:\n'
            '    name: A\n'
            '    gpg_plain: True\n'
            'subscribers:\n'
            '  sub@x.com:\n'
            '    name: S\n'
            '    gpg_plain: True\n'
        )
        migrate.migrate_list_body(body, 'mylist')
        assert body['listaccount']['list@x.com']['openpgp_plain'] is True
        assert body['admins']['admin@x.com']['openpgp_plain'] is True
        assert body['subscribers']['sub@x.com']['openpgp_plain'] is True

    def test_handles_per_list_gpg_override(self):
        # A per-list gpg override (uncommon but documented) should migrate.
        body = _yaml_load(
            'gpg:\n  sign: False\n  pgp_backend: gnupg\n'
            'admins:\n  a@x.com:\n    name: A\n'
        )
        migrate.migrate_list_body(body, 'mylist')
        assert 'gpg' not in body
        assert body['openpgp']['sign'] is False
        assert 'pgp_backend' not in body['openpgp']

    def test_handles_none(self):
        migrate.migrate_list_body(None, 'mylist')  # must not raise


class TestMigrateMain:
    def test_full_main_config(self):
        data = _yaml_load(
            'enabled: True\n'
            'gpg:\n'
            '  sign: True\n'
            '  always_trust: True\n'
            'lists:\n'
            '  mylist:\n'
            '    enabled: True\n'
            '    admins:\n'
            '      a@x.com:\n'
            '        name: A\n'
            '        gpg_plain: True\n'
        )
        migrate.migrate_main(data, 'kremail.yaml')
        assert 'gpg' not in data
        assert data['openpgp']['sign'] is True
        assert 'always_trust' not in data['openpgp']
        mylist = data['lists']['mylist']
        assert mylist['admins']['a@x.com']['openpgp_plain'] is True


# --- CLI integration tests ---

def _write_remail_tree(root):
    '''Create a minimal but realistic remail config tree at `root`.'''
    os.makedirs(root / 'lists' / 'mylist')
    (root / 'remail.yaml').write_text(
        'enabled: True\n'
        'use_smtp: True\n'
        'smime:\n'
        '  enabled: True\n'
        '  verify: True\n'
        'gpg:\n'
        '  sign: True\n'
        '  always_trust: True\n'
        '  pgp_backend: gnupg\n'
        '  gpgbinary: gpg\n'
        'lists:\n'
        '  mylist:\n'
        '    enabled: True\n'
        '    moderated: True\n'
        '    listaccount:\n'
        '      mylist@example.com:\n'
        '        name: My List\n'
        '        fingerprint: ABCDEF1234567890ABCDEF1234567890ABCDEF12\n'
        '    admins:\n'
        '      admin@example.com:\n'
        '        name: Admin\n'
        '        enabled: True\n'
        '        fingerprint: 0123456789012345678901234567890123456789\n'
        '        gpg_plain: True\n'
    )
    (root / 'lists' / 'mylist' / 'list.yaml').write_text(
        'subscribers:\n'
        '  sub1@example.com:\n'
        '    name: Sub One\n'
        '    enabled: True\n'
        '    fingerprint: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n'
        '    gpg_plain: True\n'
        '  sub2@example.com:\n'
        '    name: Sub Two\n'
        '    enabled: True\n'
        '    use_smime: True\n'
    )


def _run_migrate(src, dst):
    return subprocess.run(  # noqa: S603 — args are test-controlled
        [sys.executable, str(SCRIPT_PATH), str(src), str(dst)],
        capture_output=True, text=True,
        check=False,
    )


class TestCLIHappyPath:
    def test_end_to_end(self, tmp_path):
        src = tmp_path / 'remail'
        dst = tmp_path / 'kremail'
        _write_remail_tree(src)

        res = _run_migrate(src, dst)
        assert res.returncode == 0, res.stderr

        # Base file was renamed.
        assert not (dst / 'remail.yaml').exists()
        assert (dst / 'kremail.yaml').exists()

        # Load and sanity-check the migrated base config.
        data = YAML().load((dst / 'kremail.yaml').read_text())
        assert 'gpg' not in data
        assert data['openpgp']['sign'] is True
        assert 'pgp_backend' not in data['openpgp']
        assert 'gpgbinary' not in data['openpgp']
        assert 'always_trust' not in data['openpgp']

        admin = data['lists']['mylist']['admins']['admin@example.com']
        assert admin['openpgp_plain'] is True
        assert 'gpg_plain' not in admin

        # Load and sanity-check the migrated list.yaml.
        lst = YAML().load(
            (dst / 'lists' / 'mylist' / 'list.yaml').read_text())
        assert lst['subscribers']['sub1@example.com']['openpgp_plain'] is True
        assert 'gpg_plain' not in lst['subscribers']['sub1@example.com']

    def test_migrated_config_parses_through_main_config(self, tmp_path):
        '''The migrated YAML must load cleanly through kremail.config.'''
        from kremail.config import main_config

        src = tmp_path / 'remail'
        dst = tmp_path / 'kremail'
        _write_remail_tree(src)

        res = _run_migrate(src, dst)
        assert res.returncode == 0, res.stderr

        data = YAML().load((dst / 'kremail.yaml').read_text())
        cfg = main_config(data)

        lst = YAML().load(
            (dst / 'lists' / 'mylist' / 'list.yaml').read_text())
        cfg.lists[0].config_subscribers(lst['subscribers'])

        sub = cfg.lists[0].subscribers.get('sub1@example.com')
        assert sub.openpgp_plain is True
        admin = cfg.lists[0].admins.get('admin@example.com')
        assert admin.openpgp_plain is True

    def test_prints_key_migration_hint(self, tmp_path):
        src = tmp_path / 'remail'
        dst = tmp_path / 'kremail'
        _write_remail_tree(src)

        res = _run_migrate(src, dst)
        assert res.returncode == 0
        # User must be reminded about key material separately.
        assert '.pgpkeys' in res.stdout
        assert 'NOT migrated' in res.stdout


class TestLegacyDetection:
    '''Loading an un-migrated remail config must fail with a pointer to
    the migration tool — this is the mirror image of the migrator.'''

    def test_legacy_gpg_block_rejected(self):
        from kremail.config import KremailConfigException, main_config
        data = _yaml_load('enabled: True\ngpg:\n  sign: True\n')
        with pytest.raises(KremailConfigException) as excinfo:
            main_config(data)
        msg = str(excinfo.value)
        assert '"gpg"' in msg
        assert 'remail-config-migrate' in msg

    def test_legacy_pgp_backend_rejected(self):
        from kremail.config import KremailConfigException, openpgp_config
        data = _yaml_load('sign: True\npgp_backend: gnupg\n')
        with pytest.raises(KremailConfigException) as excinfo:
            openpgp_config('.', data)
        assert '"pgp_backend"' in str(excinfo.value)

    def test_legacy_gpg_plain_rejected(self):
        from kremail.config import KremailConfigException, account_config
        data = _yaml_load('name: A\nenabled: True\ngpg_plain: True\n')
        with pytest.raises(KremailConfigException) as excinfo:
            account_config(data, 'a@x.com', 'base')
        assert '"gpg_plain"' in str(excinfo.value)

    def test_migrated_config_is_accepted(self, tmp_path):
        '''Full loop: remail config -> migrate -> main_config succeeds.'''
        from kremail.config import main_config

        src = tmp_path / 'remail'
        dst = tmp_path / 'kremail'
        _write_remail_tree(src)
        _run_migrate(src, dst)

        data = YAML().load((dst / 'kremail.yaml').read_text())
        # Must not raise — the migrated config is valid kremail.
        main_config(data)


class TestCLIErrors:
    def test_source_missing(self, tmp_path):
        dst = tmp_path / 'kremail'
        res = _run_migrate(tmp_path / 'does-not-exist', dst)
        assert res.returncode == 2
        assert 'not a directory' in res.stderr
        assert not dst.exists()

    def test_dest_exists(self, tmp_path):
        src = tmp_path / 'remail'
        dst = tmp_path / 'kremail'
        _write_remail_tree(src)
        dst.mkdir()
        res = _run_migrate(src, dst)
        assert res.returncode == 2
        assert 'already exists' in res.stderr

    def test_missing_remail_yaml(self, tmp_path):
        src = tmp_path / 'remail'
        src.mkdir()
        # No remail.yaml inside
        dst = tmp_path / 'kremail'
        res = _run_migrate(src, dst)
        assert res.returncode == 2
        assert 'not found' in res.stderr
        assert not dst.exists()

    def test_source_is_file_not_dir(self, tmp_path):
        src = tmp_path / 'file'
        src.write_text('not a dir')
        dst = tmp_path / 'kremail'
        res = _run_migrate(src, dst)
        assert res.returncode == 2
        assert 'not a directory' in res.stderr
