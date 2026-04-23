#!/usr/bin/env sh

set -eu

# Sync the project environment including dev tools (ruff, mypy, pyright, ty,
# pytest). --all-extras is a no-op today but kept for parity with other korg
# projects in case we add optional extras later.
uv sync --all-extras --all-groups

uv run ruff format --check
uv run ruff check
uv run ty check
uv run mypy .
uv run pyright
uv run pytest --durations=20
