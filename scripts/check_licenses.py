#!/usr/bin/env python3
"""Every third-party crate Karst ships must carry an acceptable SPDX licence expression.

Checks every package reachable from a workspace member through normal or build dependencies, on any
platform. An expression is acceptable when some way of satisfying it uses only licences in ALLOWED:
OR needs one acceptable side, AND needs both, `X WITH e` needs X allowed and e in EXCEPTIONS. A
missing or unparsable expression fails (no GPL, AGPL, SSPL, BSL or unknown licences).

Usage: check_licenses.py <cargo-metadata.json>   Exit: 0 ok, 1 violation, 2 error
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ALLOWED = {
    "MIT",
    "MIT-0",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "0BSD",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "CC0-1.0",
    "Unlicense",
    "BSL-1.0",
    "MPL-2.0",
}
EXCEPTIONS = {"LLVM-exception"}


class _Parser:
    TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9.+\-]+)")

    def __init__(self, expr: str):
        # `MIT/Apache-2.0` is the legacy spelling of `MIT OR Apache-2.0`.
        text = expr.replace("/", " OR ")
        self.tokens, pos = [], 0
        while pos < len(text):
            match = self.TOKEN.match(text, pos)
            if not match:
                if text[pos:].strip():
                    raise ValueError(f"unexpected character {text[pos]!r}")
                break
            self.tokens.append(match.group(1))
            pos = match.end()
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        tok = self.peek()
        if tok is None:
            raise ValueError("unexpected end")
        self.pos += 1
        return tok

    def parse(self) -> bool:
        value = self.or_expr()
        if self.peek() is not None:
            raise ValueError(f"unexpected {self.peek()!r}")
        return value

    def or_expr(self) -> bool:
        value = self.and_expr()
        while self.peek() == "OR":
            self.take()
            right = self.and_expr()
            value = value or right
        return value

    def and_expr(self) -> bool:
        value = self.atom()
        while self.peek() == "AND":
            self.take()
            right = self.atom()
            value = value and right
        return value

    def atom(self) -> bool:
        tok = self.take()
        if tok == "(":
            value = self.or_expr()
            if self.take() != ")":
                raise ValueError("missing )")
            return value
        if tok in ("AND", "OR", "WITH", ")"):
            raise ValueError(f"unexpected {tok!r}")
        value = tok in ALLOWED
        if self.peek() == "WITH":
            self.take()
            exception = self.take()  # always consume it, even when `value` is already False
            if exception in ("AND", "OR", "WITH", "(", ")"):
                raise ValueError(f"WITH needs an exception identifier, not {exception!r}")
            value = value and exception in EXCEPTIONS
        return value


def acceptable(expr: str | None) -> bool:
    if not expr or not expr.strip():
        return False
    try:
        return _Parser(expr).parse()
    except ValueError:
        return False


def check(md: dict) -> list[str]:
    by_id = {p["id"]: p for p in md["packages"]}
    nodes = {n["id"]: n for n in md["resolve"]["nodes"]}
    members = set(md["workspace_members"])
    seen, stack = set(), list(members)
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        for dep in nodes[cur]["deps"]:
            if {k["kind"] for k in dep["dep_kinds"]} - {"dev"}:
                stack.append(dep["pkg"])
    problems = []
    for pid in sorted(seen - members, key=lambda i: (by_id[i]["name"], by_id[i]["version"])):
        p = by_id[pid]
        if not acceptable(p.get("license")):
            problems.append(
                f"{p['name']} {p['version']}: licence {p.get('license')!r} is not acceptable"
            )
    return problems


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        md = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"check_licenses: {e}", file=sys.stderr)
        return 2
    problems = check(md)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
