"""Minimal sshd_config parser.

Deliberately simple: reads top-level directives only (stops at the first
`Match` block, since conditional blocks change semantics in a way a naive
parser can't safely evaluate). That's a documented limitation, not a hidden
one — see docs/METHODOLOGY.md.
"""

from __future__ import annotations


def parse_sshd_config(text: str) -> dict[str, str]:
    directives: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("match"):
            break
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key, value = parts[0].lower(), parts[1].strip()
        if key not in directives:
            # sshd_config semantics: for each keyword, the FIRST value found wins.
            directives[key] = value
    return directives
