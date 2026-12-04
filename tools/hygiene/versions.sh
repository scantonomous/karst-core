# shellcheck shell=bash disable=SC2034  # sourced: the variables are used by its readers
# The versions of the hygiene tools that are not Python packages, read by scripts/preflight.sh
# and the CI workflows. See tools/hygiene/README.md before changing one.
GITLEAKS_VERSION=8.30.1
# The linux_arm64 release tarball, as reviewed (it matches the release's checksums.txt).
GITLEAKS_LINUX_ARM64_SHA256=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
OSV_SCANNER_VERSION=2.7.1
# Built from source at this reviewed commit (tag v2.7.1).
OSV_SCANNER_COMMIT=02f96a40691c2d155fdda799af436e111231e365
