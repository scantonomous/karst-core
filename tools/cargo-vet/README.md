# cargo-vet

The gate (`scripts/gate.sh`) needs cargo-vet **0.10.3**. Upstream publishes no aarch64 Linux
binary, so `install.sh` builds it from the pinned release source:

- **Source:** `source.tar.gz` for `v0.10.3`, SHA-256 `e9484d40…2300970`. It is byte-identical to
  tag `v0.10.3` (`cef4dd43`).
- **Lockfile:** `Cargo.lock` here is upstream's lock with 8 semver-compatible bumps onto audited
  versions (camino, console, futures-channel, generic-array, miniz_oxide, nom, smawk,
  unicode-linebreak). Its SHA-256 is in `CHECKSUMS`, and `install.sh` checks it before use.
- **Review:** every crate the binary compiles is covered by an imported audit, a mirrored peer
  trusted publisher, or our own safe-to-run audit (`../../supply-chain/audits.toml`). The 11
  crates that remain uncovered are built only for Windows, Redox, UEFI or wasm, or are
  dev-only.

To change the version: review the new release and its lockfile the same way, then update
`VERSION`, `Cargo.lock` and both checksums in `CHECKSUMS` together.

CI caches the binary: a push to main saves it right after `install.sh` builds it, keyed by the
files here, `rust-toolchain.toml` and `.github/workflows/ci.yml`, so changing any of them builds it
again.
