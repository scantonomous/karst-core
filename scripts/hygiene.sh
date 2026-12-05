#!/usr/bin/env bash
# The gate's first step: checks that compile nothing. Dependency pinning (pinstack), committed
# secrets (gitleaks), known advisories in every lockfile (osv-scanner), lint and format for the
# Python and shell scripts (ruff, shellcheck), and the GitHub Actions workflows (zizmor).
# scripts/gate.sh runs it; it can run alone too.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."

echo "-- pinstack: dependency pinning"
# fixtures: test inputs for cataloging, not dependencies.
pinstack --exclude-dir fixtures .

echo "-- gitleaks: secrets in the files"
gitleaks dir --no-banner --redact --config .gitleaks.toml .

echo "-- osv-scanner: advisories in every lockfile"
scripts/check_advisories.sh

echo "-- ruff: Python lint and format"
ruff check --no-cache .
ruff format --no-cache --check .

echo "-- shellcheck: shell scripts"
# Every *.sh and the git hooks, outside build output and test fixtures.
mapfile -t scripts < <(find . \( -path ./target -o -path ./.git -o -path '*/tests/fixtures' \) -prune \
    -o -type f \( -name '*.sh' -o -path './.githooks/*' \) -print | sort)
shellcheck "${scripts[@]}"

echo "-- zizmor: GitHub Actions workflows"
# Offline: no GitHub API calls, so no token is read or sent.
zizmor --offline --no-progress .
