#!/usr/bin/env bash
# The commit gate. The pre-commit hook and CI run this
# same script. Order matters: everything that needs no compilation runs first, so an unaudited
# crate is rejected before any of its build scripts or procedural macros can execute.
set -euo pipefail
# The repository root is this script's parent directory, not `git rev-parse`: the pre-commit hook
# runs the gate on a snapshot of the staged files, which is not a git checkout.
cd "$(dirname "$(readlink -f "$0")")/.."
export PYTHONDONTWRITEBYTECODE=1

scripts/preflight.sh

echo "== 1/5 hygiene: pinning, secrets, advisories, script lint"
scripts/hygiene.sh

echo "== 2/5 supply chain: cargo vet, no exemptions"
cargo vet --locked
python3 -I scripts/check_vet_exemptions.py supply-chain/config.toml

echo "== 3/5 licences, offline-crate allowlist, core boundary, fixtures, check tests"
metadata="$(mktemp "${TMPDIR:-/tmp}/karst-metadata.XXXXXX")"
trap 'rm -f "$metadata"' EXIT
# --all-features: optional dependencies must pass the licence and offline checks too.
cargo metadata --locked --all-features --format-version 1 > "$metadata"
python3 -I scripts/check_licenses.py "$metadata"
python3 -I scripts/check_deps.py "$metadata"
python3 -I scripts/check_core.py "$metadata"
python3 -I scripts/check_fixtures.py .
python3 -I -m unittest discover -q -s scripts/tests

echo "== 4/5 format"
cargo fmt --all --check

echo "== 5/5 lint and test"
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

echo "gate: all checks passed"
