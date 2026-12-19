# karst-core

Rust crates for scanning software artifacts safely: fetching them under an egress allowlist,
unpacking hostile archives and container images, cataloging their packages, and matching those
packages against vulnerability advisories.

karst-core is a Scantonomous project made available for community use. Scantonomous builds its
Karst scanner on these crates, and other projects can build on them too. It is licensed under the
GNU Affero General Public License, version 3 only (see [LICENSE](LICENSE)).

## Crates

| Crate | What it does | Network |
|---|---|---|
| `karst-base` | Shared types: timestamps, package identities, artifact contents and their limits, digests, and the binary file framing the other crates read and write. | none |
| `karst-version` | Version comparison for each package ecosystem: SemVer (npm, crates.io, Go), PEP 440, Debian, RPM, Maven, Alpine apk, RubyGems, NuGet and Composer. | none |
| `karst-osv` | OSV advisories and Amazon Linux advisories, reduced to what matching needs, and the mapping from packages to OSV ecosystems. | none |
| `karst-vulndb` | The local vulnerability database: one table per ecosystem, replaced atomically. | none |
| `karst-match` | A program, with no library, that matches a package's installed versions against its OSV advisories, one JSON line in and one out: per version and advisory whether it is affected and the fixed version that closes it, and per version the lowest upgrade that clears the advisories that have a fix. | none |
| `karst-registry` | An OCI and Docker registry client: references, manifests, the platform choice, size limits and token authentication. It sends nothing itself; the caller supplies the transport. | none |
| `karst-sandbox` | Runs a child process under Landlock, seccomp and resource limits, with no network. | none |
| `karst-artifacts` | A blob cache, safe extraction of tar layers and zips into a file map, and package cataloging of the extracted tree with a contained Syft build. | none |
| `karst-fetch` | An HTTP client that only reaches allowlisted or explicitly granted hosts: rustls, no proxy, timeouts, size caps, and no redirects followed. | yes |
| `karst-dbupdate` | Downloads OSV and Amazon Linux advisories, checks Amazon's repository signature, and builds the vulnerability database. | yes |

The crates marked "none" have no network code, and `scripts/check_deps.py` holds their whole
dependency graph to an allowlist (`scripts/offline_crates.txt`), so none can gain network access
through a dependency.

## Package cataloging

`karst-artifacts` catalogs packages by running a patched, minimal build of
[Syft](https://github.com/anchore/syft) as a contained child process. It verifies the binary's
SHA-256 against the pin for the target it was compiled for before each run:
`crates/karst-artifacts/karst-syft.sha256` for linux/arm64 and `karst-syft-amd64.sha256` beside it
for linux/amd64. Both are reproducible builds with Go 1.27.5. Another target doesn't compile. The
patched build is not yet published here, so cataloging needs a binary built elsewhere. Everything
else works without it, and the tests that need it are marked `#[ignore]`.

## Using the crates

The crates are not on crates.io. Depend on them from git, pinned to a tag:

```toml
[dependencies]
karst-version = { git = "https://github.com/scantonomous/karst-core", tag = "v0.1.0" }
```

The crates are built and tested on Linux. `karst-sandbox` supports Linux on aarch64 and x86_64
only, and `karst-vulndb` and `karst-dbupdate` use Unix file permissions.

`karst-sandbox` requires Landlock ABI 6, so Linux 6.12 or later with Landlock enabled. It refuses
to run a child without it, and the gate's containment tests fail rather than skip. In a
container, the host's kernel is the one that counts.

## Releases

From `v0.4.0` on, each tag `v*` has a GitHub release with two assets:
`karst-match-aarch64-linux-musl` and `karst-match-aarch64-linux-musl.sha256`. The first is the
`karst-match` program built for arm64 Linux (`aarch64-unknown-linux-musl`) and statically linked,
so it runs on any arm64 Linux whatever its C library. To verify a download, put both files in one
directory and run `sha256sum -c karst-match-aarch64-linux-musl.sha256` there.

## Building

The toolchain is pinned in `rust-toolchain.toml`. The gate also needs cargo-vet
(`tools/cargo-vet/README.md`) and the hygiene tools: pinstack, ruff, gitleaks, osv-scanner,
shellcheck and zizmor (`tools/hygiene/README.md`). Before committing, run the gate, which is the
same script CI runs:

```sh
scripts/setup.sh   # once: enables the pre-commit hook and checks the tools
scripts/gate.sh
```

The gate runs, in order:

1. hygiene, which compiles nothing (`scripts/hygiene.sh`): dependency pinning (pinstack), secrets
   (gitleaks), known advisories in every lockfile (osv-scanner, `scripts/check_advisories.sh`),
   lint and format for the Python and shell scripts (ruff, shellcheck), and the GitHub Actions
   workflow (zizmor);
2. `cargo vet` with no exemptions, before anything compiles. Every third-party crate has an
   audit in `supply-chain/` or one imported from a published audit set;
3. the licence check, the offline-crate allowlist, the boundary check (`scripts/check_core.py`:
   no crate depends on the AWS SDK's service, configuration, credential or signing crates), and
   the fixture check (`scripts/check_fixtures.py`: committed test data is synthetic);
4. `cargo fmt --check`;
5. `cargo clippy` with warnings denied, and `cargo test`.

In a pull request, CI also scans each of its commits for secrets (`gitleaks git`).

Dependencies are added only after their source has been reviewed (`supply-chain/README.md`).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
