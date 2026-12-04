# Contributing

Thank you for your interest in karst-core.

## Issues

Bug reports and feature requests are welcome as GitHub issues. For a security problem, follow
[SECURITY.md](SECURITY.md) instead.

## Pull requests

We are not accepting pull requests from outside Scantonomous yet. Scantonomous also builds
software on these crates that is not open source, so every contribution needs a contributor
agreement granting Scantonomous the rights to use it there, and that agreement is not ready.
Until it is, please open an issue describing the change you would like.

When pull requests open, they will come from forks, run CI on GitHub-hosted runners, and need a
maintainer's approval to merge.

## Working on the code

Run `scripts/setup.sh` once after cloning; it enables the pre-commit hook, which runs
`scripts/gate.sh` on what is being committed. Never commit with `--no-verify`.

- **Dependencies.** A new third-party crate, or a new version of one, needs its source reviewed
  and an audit recorded in `supply-chain/` before anything builds it. `cargo vet` runs first in
  the gate, and exemptions are not allowed.
- **Hostile input.** Every reader of archives, images, package databases and advisories must
  bound its memory and time, and fail closed: a crash, a limit or a parse error is reported as
  such, never as "nothing found".
- **Offline crates.** The crates the README marks as having no network may only depend on
  crates named in `scripts/offline_crates.txt`.
- **Test data.** Fixtures are synthetic, or public data with its source recorded beside it.
  `scripts/check_fixtures.py` refuses anything that looks like a real AWS account ID or a
  presigned URL, and any binary file not listed with its SHA-256.
