#!/usr/bin/env bash

# AlmaLinux 10 lane: the distro the korg kremail host runs on. The package
# list mirrors kremail_build_packages in the korg ansible kremail role, so
# that if a dependency ever lacks a wheel for EL10 the lane builds it from
# source the same way the host would -- or fails the same way.
#
# gnupg2 is not something production needs; it is here because the tests
# build legacy SHA-1 certs with gpg and skip without it.

set -eu

dnf -q -y install \
    python3 python3-pip python3-devel git gcc cargo rust \
    openssl-devel libffi-devel \
    gnupg2 \
    >/dev/null

# shellcheck disable=SC1091
. /src/misc/distro/_run.sh
