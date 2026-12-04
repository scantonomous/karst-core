#!/usr/bin/env bash
# Builds and installs the reviewed cargo-vet. cargo-vet publishes no aarch64 Linux binary, so we
# build its pinned release from source with the lockfile we reviewed (see README.md here):
#   1. download the v$VERSION source tarball and check its SHA-256;
#   2. replace its Cargo.lock with ours (8 semver-compatible bumps onto audited versions);
#   3. fetch with --locked (every crate checked against the lockfile's checksums), then build offline.
# Run it on an ephemeral CI runner or inside a sandbox (the review build used bwrap with no network).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
version="$(cat "$here/VERSION")"
source_sha256="$(sed -n 's/^source_sha256=//p' "$here/CHECKSUMS")"
lock_sha256="$(sed -n 's/^lock_sha256=//p' "$here/CHECKSUMS")"
[[ ${#source_sha256} -eq 64 && ${#lock_sha256} -eq 64 ]] || { echo "install.sh: CHECKSUMS is incomplete" >&2; exit 1; }

echo "$lock_sha256  $here/Cargo.lock" | sha256sum -c --quiet -
work="$(mktemp -d "${TMPDIR:-/tmp}/cargo-vet-build.XXXXXX")"
trap 'rm -rf "$work"' EXIT
curl --proto '=https' --tlsv1.2 -fsSL -o "$work/source.tar.gz" \
    "https://github.com/mozilla/cargo-vet/releases/download/v${version}/source.tar.gz"
echo "$source_sha256  $work/source.tar.gz" | sha256sum -c --quiet -
tar -xzf "$work/source.tar.gz" -C "$work"
src="$work/cargo-vet-${version}"
cp "$here/Cargo.lock" "$src/Cargo.lock"
# Build with the toolchain this repository pins, not whatever rustup default the runner has.
toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' "$here/../../rust-toolchain.toml")"
# An explicit --target-dir: CARGO_TARGET_DIR or a global build.target-dir would otherwise move the
# output away from where this script looks for it.
(cd "$src" && cargo "+$toolchain" fetch --locked \
    && cargo "+$toolchain" build --release --locked --offline --bin cargo-vet --target-dir "$work/target")
install -m 0755 "$work/target/release/cargo-vet" "${CARGO_HOME:-$HOME/.cargo}/bin/cargo-vet"
"${CARGO_HOME:-$HOME/.cargo}/bin/cargo-vet" vet --version
