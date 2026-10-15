#!/usr/bin/env sh

set -eu

# Run the test suite inside real distro containers, on each distro's own
# Python interpreter and system libraries. ci-matrix.sh sweeps Python
# versions with uv's python-build-standalone builds, which bundle their own
# OpenSSL and never touch distro crypto policy; a distro lane catches what
# that cannot see, such as how EL's system crypto behaves under kremail.
#
# Each lane mirrors how kremail is actually deployed on that distro rather
# than installing distro-packaged dependencies: production builds a plain
# venv on the system python3 and pip-installs kremail from the source tree,
# so that is what the lane tests.
#
# This is a heavy, network-dependent, pre-release check -- it pulls OS images
# and hits distro mirrors and PyPI -- so it is deliberately separate from both
# ci.sh (fast local gate) and ci-matrix.sh (interpreter sweep).
#
# Requires rootless podman. Override the lane list or the runtime:
#   DISTROS="alma10" ./distro-matrix.sh
#   PODMAN=docker ./distro-matrix.sh
#
# Each lane runs misc/distro/<lane>.sh inside its container; that recipe
# installs the distro packages, then hands off to the shared
# misc/distro/_run.sh, which builds the venv, installs kremail, prints a
# provenance report and runs pytest.

PODMAN="${PODMAN:-podman}"

# ${VAR-default} rather than ${VAR:-default}, so "DISTROS= ./distro-matrix.sh"
# is an explicit no-op instead of silently running everything.
DISTROS="${DISTROS-alma10}"

if ! command -v "$PODMAN" >/dev/null 2>&1; then
    printf 'error: %s not found; install podman (rootless) or set PODMAN=\n' "$PODMAN" >&2
    exit 2
fi

# Base image per lane. Pinned to the major versions we deploy on; bump
# deliberately, since a newer image may ship a newer Python or OpenSSL and
# quietly change what the lane covers.
image_for() {
    case "$1" in
        alma10) echo 'quay.io/almalinuxorg/almalinux:10' ;;
        *) printf 'error: unknown distro lane: %s\n' "$1" >&2; return 1 ;;
    esac
}

# The source tree is bind-mounted read-only; --security-opt label=disable
# avoids relabelling the host checkout under SELinux (rootless podman would
# otherwise fail to read it, or rewrite its labels with :z/:Z).
run_lane() {
    _d="$1"
    _img=$(image_for "$_d") || return 1
    printf '\n============================ %s (%s) ============================\n' \
        "$_d" "$_img"
    "$PODMAN" run --rm --security-opt label=disable \
        -v "$PWD:/src:ro" "$_img" bash "/src/misc/distro/$_d.sh"
}

# Collect failures so the run reports the whole matrix instead of bailing on
# the first red lane.
failed=""
for d in $DISTROS; do
    if ! run_lane "$d"; then
        failed="$failed $d"
    fi
done

if [ -n "$failed" ]; then
    printf '\nFAILURES:%s\n' "$failed"
    exit 1
fi

if [ -n "$DISTROS" ]; then
    printf '\nAll distro lanes passed: %s\n' "$DISTROS"
fi
