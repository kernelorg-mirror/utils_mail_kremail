# SPDX-License-Identifier: GPL-2.0-only

import shutil
import subprocess

import pytest


@pytest.fixture(scope="session")
def sha1_cert(tmp_path_factory):
    """Binary export of a real cert with SHA-1-only binding signatures.

    pysequoia won't emit SHA-1 bindings, so we bootstrap one with
    gpg --cert-digest-algo SHA1. Under StandardPolicy such a cert has
    no valid primary binding at all, which makes Cert.user_ids and
    Cert.expiration raise and encrypt() refuse it -- the legacy key
    shape that keeps tripping up both the daemon and the tools.
    Session-scoped because keygen is the slow part and the bytes are
    immutable. Skipped if gpg isn't on PATH.
    """
    gpg = shutil.which("gpg")
    if gpg is None:
        pytest.skip("gpg not available")
    gnupghome = tmp_path_factory.mktemp("sha1-gnupghome")
    gnupghome.chmod(0o700)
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
