# Hygiene tools

`scripts/hygiene.sh`, the gate's first step, runs six tools. `scripts/preflight.sh` checks that
each is installed at the version pinned here, and CI installs them the same way. Every pinned
artifact was reviewed before it was pinned.

| Tool | What it checks | Pin | Install |
|---|---|---|---|
| pinstack | Every dependency file pins exact versions with hashes (lockfiles, workflows, requirements) | `requirements.txt` | `pip install --require-hashes -r tools/hygiene/requirements.txt` into a virtual environment, then put `pinstack`, `ruff` and `zizmor` on `PATH` |
| ruff | Lint (including flake8-bandit's security rules) and format for the Python scripts (`ruff.toml`) | `requirements.txt` | as above |
| gitleaks | Secrets in the files (`.gitleaks.toml`); in a pull request, CI also scans each commit (`.gitleaksignore` lists past test data) | `versions.sh`: version and the linux_arm64 tarball's SHA-256 | the release tarball for your platform, checked against the release's `checksums.txt` (arm64: against the pinned SHA-256) |
| osv-scanner | Known advisories in every lockfile (`scripts/check_advisories.sh`; accepted ones in `osv/`, one file per lockfile) | `versions.sh`: version and source commit | built from the pinned commit: `go build -trimpath ./cmd/osv-scanner` with `CGO_ENABLED=0 GOFLAGS=-mod=readonly` (Go 1.27), as CI does |
| shellcheck | The shell scripts and git hooks | none: the distribution's package | `apt install shellcheck` (or your distribution's equivalent) |
| zizmor | The GitHub Actions workflows: template injection, credential persistence, excessive permissions and similar (default persona; `--offline`, so it calls no GitHub API) | `requirements.txt` | as for pinstack |

The advisory check downloads the OSV databases (crates.io and Go, a few MB) on each run and sends
nothing about the repository. Offline, `KARST_ADVISORIES_CACHED=1` checks against the copy
already cached.

## Accepting an advisory

An advisory in the workspace's `Cargo.lock` is fixed, never accepted. One in a tool's lockfile
(`tools/cargo-vet/Cargo.lock`) can be accepted in that lockfile's file under `osv/`, with a reason saying why Karst cannot reach it and an
`effectiveUntil` date. When the date passes, the gate fails again.

## Changing a pin

Review the new version first, then update the pin and the matching hashes
here. For ruff and zizmor, list only the wheels whose hashes the review verified. CI keys its
osv-scanner build cache on `versions.sh`, so a new commit there rebuilds it.
