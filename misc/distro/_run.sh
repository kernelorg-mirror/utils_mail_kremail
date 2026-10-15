#!/usr/bin/env bash

# Shared in-container runner, sourced by each distro/<lane>.sh after it has
# installed that distro's own packages. It installs kremail the way the
# production deployment does -- a plain venv on the system python3, then
# `pip install` of the source tree with dependencies resolved from PyPI --
# reports what it ended up with, and runs the suite.
#
# The venv deliberately does not use --system-site-packages: production
# doesn't either, so distro copies of cryptography or ruamel.yaml would make
# the lane test something nobody runs.

set -eu

# The bind mount is read-only; copy to a writable tree so pip and pytest can
# write build and cache files.
cp -r /src /build
cd /build

export PIP_DISABLE_PIP_VERSION_CHECK=1
python3 -m venv /venv
# shellcheck disable=SC1091
. /venv/bin/activate

# Unpinned like the deployment, which takes the newest dependencies rather
# than requirements.txt. If the role ever switches to the hashed pins, add
# `-r requirements.txt` here too, or the lane tests a different set.
pip install -q .
# Test-only requirements; the dev group's linters and type checkers already
# run in ci.sh and say nothing distro-specific.
pip install -q pytest PyYAML

echo '=== provenance ==='
python - <<'PY'
import importlib.metadata as md
import ssl
import sys

print(f'  {"python":22} {sys.version.split()[0]}  [{sys.executable}]')
print(f'  {"ssl":22} {ssl.OPENSSL_VERSION}')
# cryptography links its own OpenSSL inside the wheel; this is the one
# S/MIME actually runs on, which may differ from the ssl line above.
from cryptography.hazmat.backends.openssl.backend import backend
print(f'  {"cryptography openssl":22} {backend.openssl_version_text()}')
for dist in ('kremail', 'pysequoia', 'cryptography', 'flufl.bounce',
             'inotify_simple', 'ruamel.yaml', 'PyYAML', 'pytest'):
    try:
        print(f'  {dist:22} {md.version(dist)}')
    except md.PackageNotFoundError:
        print(f'  {dist:22} absent')
PY
printf '  %-22s %s\n' gpg "$(gpg --version | head -1)"

# The entry points are what procmail actually invokes, and they import the
# whole package, so they fail on a missing dependency a bare import misses.
echo '=== entry points ==='
kremail-pipe --version
kremail-chkcfg --version

# Rootless containers charge inotify instances to the host user's
# fs.inotify.max_user_instances, which a desktop session can nearly
# exhaust on its own. Fail with the cause instead of letting the daemon's
# inotify tests die with a bare EMFILE.
if ! python -c 'from inotify_simple import INotify; INotify().close()' 2>/dev/null; then
    echo 'error: cannot create an inotify instance; the host user has hit' >&2
    echo '       fs.inotify.max_user_instances. Raise it on the host, e.g.:' >&2
    echo '         sudo sysctl fs.inotify.max_user_instances=1024' >&2
    exit 1
fi

# -rs lists skip reasons: the gpg-backed SHA-1 tests skip silently without
# gpg, and a green lane that skipped them would overstate its coverage.
echo '=== pytest ==='
python -m pytest tests -q -rs -p no:cacheprovider
