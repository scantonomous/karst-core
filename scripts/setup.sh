#!/usr/bin/env bash
# One-time setup for a clone or worktree. git never runs a hook from the repository by itself.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
git config core.hooksPath .githooks
echo "setup: pre-commit hook enabled (.githooks/pre-commit runs scripts/gate.sh)"
scripts/preflight.sh && echo "setup: preflight passed"
