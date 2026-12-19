#!/usr/bin/env python3
"""The offline crates never reach the network, even transitively: karst-base, karst-vulndb,
karst-version, karst-osv, karst-registry, karst-sandbox, karst-artifacts and karst-match.
karst-version compares versions taken from hostile catalogs; karst-osv parses advisories, whose
download lives in karst-dbupdate; karst-registry holds the registry protocol and sends nothing
itself, its user supplying the transport; karst-sandbox runs a child with no network;
karst-artifacts extracts and catalogs what was fetched elsewhere; karst-match matches versions
against advisories it reads on standard input. Only karst-fetch and karst-dbupdate may use the
network.

An allowlist, not a denylist (a denylist cannot name every HTTP, TLS or cloud SDK crate). Every
package reachable from an offline crate through normal or build dependencies, on any platform, must
be named in scripts/offline_crates.txt. Dev-dependencies are not shipped and are not checked.

Usage: check_deps.py <cargo-metadata.json> [allowlist]   Exit: 0 ok, 1 violation, 2 error
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

OFFLINE_CRATES = [
    "karst-base",
    "karst-vulndb",
    "karst-version",
    "karst-osv",
    "karst-registry",
    "karst-sandbox",
    "karst-artifacts",
    "karst-match",
]


def load_allowlist(path: Path) -> set[str]:
    names = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            names.add(line)
    return names


def check(md: dict, offline: list[str], allow: set[str]) -> list[str]:
    by_id = {p["id"]: p for p in md["packages"]}
    nodes = {n["id"]: n for n in md["resolve"]["nodes"]}
    members = {by_id[i]["name"]: i for i in md["workspace_members"]}
    problems = []
    for crate in offline:
        if crate not in members:
            problems.append(f"{crate}: not a workspace member")
            continue
        seen, stack, parent = set(), [members[crate]], {}
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for dep in nodes[cur]["deps"]:
                kinds = {k["kind"] for k in dep["dep_kinds"]}
                if kinds - {"dev"}:
                    parent.setdefault(dep["pkg"], cur)
                    stack.append(dep["pkg"])
        for pid in sorted(seen - {members[crate]}, key=lambda i: by_id[i]["name"]):
            name = by_id[pid]["name"]
            if name not in allow:
                path, cur = [name], pid
                while cur in parent:
                    cur = parent[cur]
                    path.append(by_id[cur]["name"])
                problems.append(
                    f"{crate} reaches {name} (via {' <- '.join(path)}), which is not in the offline allowlist"
                )
    return problems


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    allow_path = Path(argv[2]) if len(argv) > 2 else Path(__file__).with_name("offline_crates.txt")
    try:
        md = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        allow = load_allowlist(allow_path)
    except (OSError, ValueError) as e:
        print(f"check_deps: {e}", file=sys.stderr)
        return 2
    problems = check(md, OFFLINE_CRATES, allow)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
