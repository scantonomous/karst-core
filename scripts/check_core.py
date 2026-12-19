#!/usr/bin/env python3
"""The karst-core boundary: the crates stand alone.

Each crate in CORE_CRATES may reach, through normal, build or its own dev-dependencies, only
other core crates and third-party packages, and never an AWS SDK service, configuration,
credential or signing crate (FORBIDDEN_PREFIXES); its dev-dependencies count too. A
dependency's dev-dependencies are never built and are not in the resolved graph.

Usage: check_core.py <cargo-metadata.json>   Exit: 0 ok, 1 violation, 2 error
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

CORE_CRATES = [
    "karst-artifacts",
    "karst-base",
    "karst-dbupdate",
    "karst-fetch",
    "karst-match",
    "karst-osv",
    "karst-registry",
    "karst-sandbox",
    "karst-version",
    "karst-vulndb",
]

# The AWS SDK's service, configuration, credential and signing crates. Not aws-smithy-*: its HTTP
# client is what karst-fetch (a core crate) is built on, the same vetted stack Karst uses.
FORBIDDEN_PREFIXES = (
    "aws-sdk-",
    "aws-config",
    "aws-types",
    "aws-runtime",
    "aws-credential-types",
    "aws-sigv4",
)


def check(md: dict, core: list[str]) -> list[str]:
    by_id = {p["id"]: p for p in md["packages"]}
    nodes = {n["id"]: n for n in md["resolve"]["nodes"]}
    members = {by_id[i]["name"]: i for i in md["workspace_members"]}
    core_ids = {members[c] for c in core if c in members}
    problems = []
    for crate in core:
        if crate not in members:
            problems.append(f"{crate}: not a workspace member")
            continue
        root = members[crate]
        seen, stack, parent = set(), [root], {}
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for dep in nodes[cur]["deps"]:
                kinds = {k["kind"] or "normal" for k in dep["dep_kinds"]}
                if cur != root:
                    kinds.discard("dev")
                if not kinds:
                    continue
                if dep["pkg"] not in parent and dep["pkg"] != root:
                    parent[dep["pkg"]] = (cur, "/".join(sorted(kinds)))
                stack.append(dep["pkg"])
        for pid in sorted(seen - {root}, key=lambda i: by_id[i]["name"]):
            name = by_id[pid]["name"]
            private = pid in members.values() and pid not in core_ids
            if not private and not name.startswith(FORBIDDEN_PREFIXES):
                continue
            path, cur = [], pid
            while cur in parent:
                up, kind = parent[cur]
                path.append(f"{by_id[cur]['name']} ({kind})")
                cur = up
            what = "a crate outside the core" if private else "an AWS SDK crate"
            problems.append(f"{crate} reaches {name}, {what} (via {' <- '.join(path)} <- {crate})")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        md = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"check_core: {e}", file=sys.stderr)
        return 2
    problems = check(md, CORE_CRATES)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
