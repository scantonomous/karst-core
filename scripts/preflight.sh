#!/usr/bin/env bash
# Checks that the tools the gate and the build need are present, at the versions it expects.
# Install anything missing from your distribution's signed packages (C toolchain, Python 3.11+),
# the pinned Rust toolchain via rust-toolchain.toml, and cargo-vet as tools/cargo-vet/README.md
# describes. Nothing here installs anything.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."
missing=0
need() { command -v "$1" >/dev/null 2>&1 || { echo "preflight: missing $1 ($2)" >&2; missing=1; }; }

need cargo "Rust toolchain via rustup, pinned by rust-toolchain.toml"
need python3 "Python 3.11+ for scripts/"
need cc "C compiler and linker for the GNU target (build scripts such as ring's)"

if command -v python3 >/dev/null 2>&1 && ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
    echo "preflight: python3 is older than 3.11 (tomllib is required)" >&2; missing=1
fi
want_rust="$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
if command -v rustc >/dev/null 2>&1; then
    have_rust="$(rustc --version | awk '{print $2}')"
    [[ "$have_rust" == "$want_rust" ]] || { echo "preflight: rustc $have_rust, rust-toolchain.toml pins $want_rust" >&2; missing=1; }
fi
want_vet="$(cat tools/cargo-vet/VERSION)"
if have_vet="$(cargo vet --version 2>/dev/null | awk '{print $2}')" && [[ -n "$have_vet" ]]; then
    [[ "$have_vet" == "$want_vet" ]] || { echo "preflight: cargo-vet $have_vet, expected $want_vet" >&2; missing=1; }
else
    echo "preflight: missing cargo-vet $want_vet (see tools/cargo-vet/README.md)" >&2; missing=1
fi

# The hygiene tools (scripts/hygiene.sh), at the versions tools/hygiene pins; see its README.
# The distribution supplies shellcheck, at whatever version it ships.
# shellcheck source=tools/hygiene/versions.sh
. tools/hygiene/versions.sh
pinned() { sed -n "s/^$1==\([^ ]*\).*/\1/p" tools/hygiene/requirements.txt; }
version() { # tool, wanted version, the tool's version output
    if [[ -z "$2" ]]; then
        echo "preflight: cannot read the pinned version of $1 from tools/hygiene" >&2; missing=1
    elif [[ -z "$3" ]]; then
        echo "preflight: missing $1 $2 (see tools/hygiene/README.md)" >&2; missing=1
    elif ! [[ "$3" =~ (^|[^0-9.])v?${2//./\\.}($|[^0-9.]) ]]; then
        echo "preflight: $1 reports '$3', expected $2 (see tools/hygiene/README.md)" >&2; missing=1
    fi
}
version pinstack "$(pinned pinstack)" "$(pinstack --version 2>/dev/null || true)"
version ruff "$(pinned ruff)" "$(ruff --version 2>/dev/null || true)"
version gitleaks "$GITLEAKS_VERSION" "$(gitleaks version 2>/dev/null || true)"
version osv-scanner "$OSV_SCANNER_VERSION" "$(osv-scanner --version 2>/dev/null | head -1 || true)"
version zizmor "$(pinned zizmor)" "$(zizmor --version 2>/dev/null || true)"
need shellcheck "your distribution's shellcheck package"
exit "$missing"
