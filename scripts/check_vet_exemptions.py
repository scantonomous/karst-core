#!/usr/bin/env python3
"""Fail if supply-chain/config.toml exempts a crate or weakens a policy.

- **Exemptions.** `cargo vet init` exempts every existing dependency, writing
  `[[exemptions.<crate>]]` tables. A text match on "[[exemptions]]" would miss those, so this parses
  the TOML.
- **Policies.** A `[policy.<crate>]` entry can lower `criteria`, `dev-criteria` or
  `dependency-criteria`, which lets an unreviewed crate pass just as an exemption would. Any value
  other than safe-to-deploy (or safe-to-run for dev-criteria) must be listed in
  scripts/approved_vet_policy.toml, which records the decision and why.

Usage: check_vet_exemptions.py [path/to/config.toml]   Exit: 0 ok, 1 violation, 2 error
"""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

APPROVED = Path(__file__).with_name("approved_vet_policy.toml")
DEFAULT_OK = {
    "criteria": {"safe-to-deploy"},
    "dev-criteria": {"safe-to-deploy", "safe-to-run"},
    "dependency-criteria": {"safe-to-deploy"},
}


def load_approved(path: Path) -> dict[tuple[str, str, str], set[str]]:
    """(policy key, field, dependency or "") -> approved criteria."""
    with path.open("rb") as f:
        data = tomllib.load(f)
    out: dict[tuple[str, str, str], set[str]] = {}
    for entry in data.get("approved", []):
        key = (entry["policy"], entry["field"], entry.get("dependency", ""))
        out.setdefault(key, set()).update(_as_set(entry["criteria"]))
    return out


def _as_set(value) -> set[str]:
    return {value} if isinstance(value, str) else set(value)


def check(path: Path, approved: dict | None = None) -> list[str]:
    with path.open("rb") as f:
        config = tomllib.load(f)
    if approved is None:
        approved = load_approved(APPROVED)
    problems = []
    exemptions = config.get("exemptions") or {}
    if exemptions:
        count = sum(len(v) if isinstance(v, list) else 1 for v in exemptions.values())
        names = ", ".join(sorted(exemptions)[:10]) + (" ..." if len(exemptions) > 10 else "")
        problems.append(
            f"{path}: {count} cargo-vet exemptions ({len(exemptions)} crates: {names}); audit them instead"
        )
    for key, entry in (config.get("policy") or {}).items():
        for field in ("criteria", "dev-criteria"):
            if field in entry:
                values = _as_set(entry[field])
                if not values or not values <= DEFAULT_OK[field] | approved.get(
                    (key, field, ""), set()
                ):
                    problems.append(
                        f"{path}: [policy.{key}] {field} = {sorted(values)} is not approved"
                    )
        for dep, value in (entry.get("dependency-criteria") or {}).items():
            values = _as_set(value)
            allowed = DEFAULT_OK["dependency-criteria"] | approved.get(
                (key, "dependency-criteria", dep), set()
            )
            if not values or not values <= allowed:
                problems.append(
                    f"{path}: [policy.{key}] dependency-criteria {dep} = {sorted(values)} is not approved"
                )
    return problems


def main(argv: list[str]) -> int:
    path = Path(argv[1]) if len(argv) > 1 else Path("supply-chain/config.toml")
    try:
        problems = check(path)
    except (OSError, tomllib.TOMLDecodeError) as e:
        print(f"check_vet_exemptions: cannot read {path}: {e}", file=sys.stderr)
        return 2
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
