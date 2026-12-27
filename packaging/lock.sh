#!/usr/bin/env bash
# Code Created by: Eric Bertero
#
# [2026-12-27]
# * lock.sh
# * Writes the exact version and checksum of every library into the requirements files.
#
# Run it after changing the libraries in pyproject.toml or in one of the .in files.
# Versions that still fit stay the same. Add --upgrade to get the newest ones.

# Stop on the first error
set -euo pipefail
# Work from the project folder, wherever this gets started
cd "$(dirname "$0")/.."

# --universal makes one list that works on Windows, macOS and Linux
lock() {
  uv pip compile -q --universal --python-version 3.12 --generate-hashes --no-annotate \
    --custom-compile-command "packaging/lock.sh" "$@"
}

# Everything for the tests and the Windows app
lock --extra dev --extra windows pyproject.toml packaging/tools.in -o requirements.txt "$@"
# Only what builds the released package, so the test tools stay away from it
lock packaging/build.in -o packaging/requirements-build.txt "$@"
# The security scanners
lock packaging/checks.in -o packaging/requirements-checks.txt "$@"
