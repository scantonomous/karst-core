# supply-chain

The [cargo-vet](https://mozilla.github.io/cargo-vet/) store. `scripts/gate.sh` runs
`cargo vet --locked` before anything compiles, so a crate enters `Cargo.lock` only once it is
covered here.

- `config.toml`: audit imports (Google, Mozilla, Bytecode Alliance, ISRG, Zcash, Embark) and
  policy. It must never contain exemptions; `scripts/check_vet_exemptions.py` enforces that.
- `audits.toml`: our own audits (safe-to-deploy unless noted), trusted publishers, and the
  custom criterion `reviewed-for-native-certs`.
  - Trusted publishers: the AWS SDK release bot for the generated `aws-sdk-*` service crates
    only, and publishers that Google, Mozilla, Bytecode Alliance or ISRG trust for the same crate,
    copied with the peer's own date window.
  - Every audit's notes say what was reviewed and why. Audits recorded "with documented scope"
    record the usage rule the crates follow.
- `imports.lock`: the imported audits this store relies on. Refresh it with
  `cargo vet regenerate imports`; `--locked` needs it current and the store formatted
  (`cargo vet fmt`).

## Policies

`config.toml` holds two version-pinned policies, added with the HTTP client:
`rustls-native-certs` 0.8.5 accepts `security-framework` at the custom `reviewed-for-native-certs`
criterion (macOS trust store only), and `security-framework` 3.7.0 holds its own dependencies to
`safe-to-deploy`. They are pinned on purpose: upgrading either crate means reviewing it again.
