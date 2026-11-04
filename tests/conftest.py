# SPDX-License-Identifier: GPL-2.0-only

import shutil
import subprocess

import pytest


@pytest.fixture(scope="session", autouse=True)
def _stop_gpg_agents(tmp_path_factory):
    """Stop the gpg-agents that the tests started for their temp keyrings.

    gpg starts an agent for every GNUPGHOME it uses, and the agent keeps
    running after gpg exits. pytest keeps the temp directories of the last
    runs, so their agents pile up until they use all inotify instances,
    and then the inotify tests in test_kremaild fail. Cleaning up here
    covers every test that uses a GNUPGHOME under pytest's temp directory.
    """
    yield
    gpgconf = shutil.which("gpgconf")
    if gpgconf is None:
        return
    # gpg-agent creates private-keys-v1.d in its GNUPGHOME when it starts.
    for keys_dir in tmp_path_factory.getbasetemp().rglob("private-keys-v1.d"):
        subprocess.run(
            [gpgconf, "--homedir", str(keys_dir.parent), "--kill", "all"],
            capture_output=True,
            check=False,
        )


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
    subprocess.run(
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
    res = subprocess.run(
        [gpg, "--export", "legacy@example.com"],
        env=env,
        check=True,
        capture_output=True,
    )
    return res.stdout


@pytest.fixture
def gpg_ocb_encrypt(tmp_path):
    """Return a function that encrypts like GnuPG 2.4 to an AEAD key.

    Unpatched GnuPG 2.4 then emits LibrePGP's OCB Encrypted Data packet,
    which sequoia can't decrypt. Debian and Fedora patch this out, so
    --force-ocb gives the same packet on any gpg. pysequoia can't produce
    it, so only a real gpg gives us an honest sample. Skipped if gpg
    isn't on PATH.
    """
    gpg = shutil.which("gpg")
    if gpg is None:
        pytest.skip("gpg not available")
    gnupghome = tmp_path / "ocb-gnupghome"
    gnupghome.mkdir(mode=0o700)
    env = {"GNUPGHOME": str(gnupghome), "PATH": "/usr/bin:/bin"}

    def encrypt(cert, data):
        subprocess.run(
            [gpg, "--batch", "--import"],
            input=str(cert).encode(),
            env=env,
            check=True,
            capture_output=True,
        )
        res = subprocess.run(
            [
                gpg,
                "--batch",
                "--trust-model",
                "always",
                "--force-ocb",
                "--armor",
                "--encrypt",
                "--recipient",
                cert.fingerprint,
            ],
            input=data,
            env=env,
            check=True,
            capture_output=True,
        )
        return res.stdout.decode()

    return encrypt


@pytest.fixture(scope="session")
def gpg_aead_list_key(tmp_path_factory):
    """Return a list key that advertises AEAD, before and after the fix.

    Keys like this are what GnuPG 2.3 and newer make by default, and why
    some senders' GnuPG 2.4 encrypts list mail with OCB. --compliance=gnupg
    makes patched GnuPG builds (Debian) add the AEAD preferences too.

    The dict has "fpr", the armored "secret" key with AEAD, and the
    armored "fixed" public key after the documented setpref fix.
    Session-scoped because keygen is the slow part. Skipped if gpg isn't
    on PATH.
    """
    gpg = shutil.which("gpg")
    if gpg is None:
        pytest.skip("gpg not available")
    gnupghome = tmp_path_factory.mktemp("aead-gnupghome")
    gnupghome.chmod(0o700)
    env = {"GNUPGHOME": str(gnupghome), "PATH": "/usr/bin:/bin"}
    common = [gpg, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
    subprocess.run(
        [
            *common,
            "--compliance",
            "gnupg",
            "--quick-generate-key",
            "List <list@example.com>",
            "default",
            "default",
            "never",
        ],
        env=env,
        check=True,
        capture_output=True,
    )
    res = subprocess.run(
        [*common, "--with-colons", "--list-keys", "list@example.com"],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    fpr = next(
        line.split(":")[9]
        for line in res.stdout.splitlines()
        if line.startswith("fpr:")
    )
    secret = subprocess.run(
        [*common, "--armor", "--export-secret-keys", fpr],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    subprocess.run(
        [*common, "--command-fd", "0", "--edit-key", fpr],
        input="setpref AES256 AES192 AES128 SHA512 SHA384 SHA256 "
        "ZLIB BZIP2 ZIP Uncompressed\ny\nsave\n",
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    fixed = subprocess.run(
        [*common, "--armor", "--export", fpr],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return {"fpr": fpr.lower(), "secret": secret, "fixed": fixed}
