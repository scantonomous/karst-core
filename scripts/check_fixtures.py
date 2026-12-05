#!/usr/bin/env python3
"""Committed fixtures are synthetic.

Scans every directory named `fixtures` in the repository (tests/fixtures and crate-level ones such
as crates/<crate>/tests/fixtures), skipping .git and build output. In them:

- every 12-digit number must be 123456789012 or listed in tests/fixtures/ALLOWED_ACCOUNT_IDS (all
  synthetic), except under VERSION_VECTOR_DIRS: the version comparators' reference test vectors
  hold 12-digit version strings (Maven's leading-zero cases, an apk date version) and no AWS data;
- no file may contain the parameters of a presigned URL, which carry live signatures and credential
  material;
- every file must be UTF-8 text, so it can be reviewed, except a binary file listed in
  tests/fixtures/ALLOWED_BINARY_FIXTURES with its exact SHA-256 (any change to its bytes fails).

This is an allowlist, so it needs no private input and runs the same in CI. A missing
tests/fixtures (where the allowlist lives) or a missing root passed on the command line is an
error, not a pass.

Usage: check_fixtures.py [repo-root]   Exit: 0 ok, 1 violation, 2 error
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

DEFAULT_ACCOUNT = "123456789012"
ALLOWLIST = Path("tests/fixtures/ALLOWED_ACCOUNT_IDS")
BINARY_ALLOWLIST = Path("tests/fixtures/ALLOWED_BINARY_FIXTURES")
ACCOUNT_RE = re.compile(r"(?<![0-9])[0-9]{12}(?![0-9])")
FORBIDDEN = ("X-Amz-Signature", "X-Amz-Credential", "X-Amz-Security-Token")
SKIP_DIRS = {".git", "target", "node_modules", "__pycache__"}
# Fixture directories exempt from the account-ID rule only (UTF-8 and presigned URLs still apply).
VERSION_VECTOR_DIRS = (("crates", "karst-version", "tests", "fixtures"),)
# Signed files kept byte for byte (a signature covers them, so a digit can't be changed): in these
# only, a 12-digit run inside a 64-character hex SHA-256 digest is part of the digest, not an ID.
SIGNED_FIXTURES = (
    ("crates", "karst-osv", "tests", "fixtures", "amazon", "al2023-core-repomd.xml"),
)
SHA256_HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")


def in_digest(line: str, start: int, end: int) -> bool:
    """Whether line[start:end] lies inside a 64-character hex digest."""
    return any(m.start() <= start and end <= m.end() for m in SHA256_HEX_RE.finditer(line))


def account_ids_apply(root: Path) -> bool:
    """False only for a root that is one of VERSION_VECTOR_DIRS."""
    return not any(root.parts[-len(d) :] == d for d in VERSION_VECTOR_DIRS)


def discover(repo: Path) -> list[Path]:
    """Every directory named `fixtures` below repo, outside SKIP_DIRS."""
    found, stack = [], [repo]
    while stack:
        cur = stack.pop()
        for child in sorted(cur.iterdir()):
            if child.is_dir() and not child.is_symlink() and child.name not in SKIP_DIRS:
                if child.name == "fixtures":
                    found.append(child)
                else:
                    stack.append(child)
    return sorted(found)


def binary_allowlist(path: Path, problems: list[str]) -> dict[str, str]:
    """`<sha256>  <repo-relative path>` lines: path -> SHA-256. A malformed line is a problem."""
    allowed: dict[str, str] = {}
    if not path.exists():
        return allowed
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        problems.append(f"{path}: not UTF-8 text")
        return allowed
    for n, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            problems.append(f"{path}:{n}: not `<sha256>  <path>`: {line!r}")
            continue
        allowed[parts[1]] = parts[0]
    return allowed


def check(roots: list[Path], allowlist: Path, repo: Path | None = None) -> list[str]:
    problems, allowed = [], {DEFAULT_ACCOUNT}
    repo = repo if repo is not None else allowlist.parent.parent.parent
    binaries = binary_allowlist(repo / BINARY_ALLOWLIST, problems)
    # An entry whose file is gone is stale: a later file at that path must be reviewed anew.
    for rel in binaries:
        if not (repo / rel).is_file():
            problems.append(f"{BINARY_ALLOWLIST}: {rel} is listed but does not exist")
    if allowlist.exists():
        for n, line in enumerate(allowlist.read_text(encoding="utf-8").splitlines(), 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            if re.fullmatch(r"[0-9]{12}", line):
                allowed.add(line)
            else:
                problems.append(f"{allowlist}:{n}: not a 12-digit account ID: {line!r}")
    for root in roots:
        if not root.is_dir():
            problems.append(f"{root}: fixtures directory does not exist")
            continue
        for path in sorted(p for p in root.rglob("*") if p.is_file() and p != allowlist):
            # The one real binary allowlist only: a file of that name anywhere else is checked.
            if path.resolve() == (repo / BINARY_ALLOWLIST).resolve():
                continue
            try:
                rel = path.resolve().relative_to(repo.resolve()).as_posix()
            except ValueError:
                rel = None
            if rel is not None and rel in binaries:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                if digest != binaries[rel]:
                    problems.append(
                        f"{path}: SHA-256 {digest} is not the one {BINARY_ALLOWLIST.name} allows"
                    )
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                problems.append(
                    f"{path}: not UTF-8 text; fixtures must be reviewable text ({BINARY_ALLOWLIST.name} lists the exceptions)"
                )
                continue
            check_ids = account_ids_apply(root)
            signed = any(path.parts[-len(f) :] == f for f in SIGNED_FIXTURES)
            for n, line in enumerate(text.splitlines(), 1):
                for found in ACCOUNT_RE.finditer(line) if check_ids else ():
                    match = found.group(0)
                    if signed and in_digest(line, found.start(), found.end()):
                        continue
                    if match not in allowed:
                        problems.append(
                            f"{path}:{n}: account-like ID {match} is not synthetic ({ALLOWLIST.name})"
                        )
                for marker in FORBIDDEN:
                    if marker.lower() in line.lower():
                        problems.append(
                            f"{path}:{n}: contains {marker}; replace presigned URLs with synthetic ones"
                        )
    return problems


def main(argv: list[str]) -> int:
    repo = Path(argv[1]) if len(argv) > 1 else Path(".")
    try:
        if not (repo / ALLOWLIST.parent).is_dir():
            print(
                f"check_fixtures: {repo / ALLOWLIST.parent} is missing (it holds {ALLOWLIST.name})",
                file=sys.stderr,
            )
            return 2
        problems = check(discover(repo), repo / ALLOWLIST, repo)
    except OSError as e:
        print(f"check_fixtures: {e}", file=sys.stderr)
        return 2
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
