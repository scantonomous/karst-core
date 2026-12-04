#!/usr/bin/env bash
# Checks every lockfile against the OSV advisory databases (osv-scanner). Each lockfile gets its
# own ignore file under tools/hygiene/osv, always passed explicitly so that no osv-scanner.toml
# elsewhere in the tree can apply; the workspace's Cargo.lock gets an empty one. The databases are
# downloaded on each run (crates.io and Go, a few MB) into osv-scanner's cache; set
# KARST_ADVISORIES_CACHED=1 to check against the cached copy without the network, for example
# offline. CI never sets it.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."

download=(--download-offline-databases)
if [[ "${KARST_ADVISORIES_CACHED:-}" == 1 ]]; then
    echo "check_advisories: KARST_ADVISORIES_CACHED=1, using the cached databases" >&2
    download=()
fi

# lockfile, then its ignore file.
checks=(
    Cargo.lock tools/hygiene/osv/workspace.toml
    tools/cargo-vet/Cargo.lock tools/hygiene/osv/cargo-vet.toml
)
work="$(mktemp -d "${TMPDIR:-/tmp}/karst-osv.XXXXXX")"
trap 'rm -rf "$work"' EXIT
out="$work/out"
status=0
for ((i = 0; i < ${#checks[@]}; i += 2)); do
    lockfile="${checks[i]}"
    ignores="${checks[i + 1]}"
    if ! osv-scanner scan source --offline-vulnerabilities --no-call-analysis=all \
        "${download[@]}" --config "$ignores" \
        --lockfile "$lockfile" > "$out" 2>&1; then
        cat "$out"
        echo "check_advisories: $lockfile has advisories (or the scan failed)" >&2
        status=1
    else
        echo "check_advisories: $lockfile clean"
    fi
done
exit "$status"
