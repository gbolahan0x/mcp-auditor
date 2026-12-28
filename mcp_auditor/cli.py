"""CLI: mcp-auditor [options] FILE...

Exit codes: 0 = no findings at/above --fail-on threshold (default High),
1 = findings at/above threshold, 2 = usage / unreadable input.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .checks import SEVERITIES, SEV_RANK, Report, audit
from .sarif import render_sarif


def render_text(reports: list[Report]) -> str:
    lines: list[str] = []
    for r in reports:
        lines.append(f"== {r.source} ==")
        lines.append(f"Servers: {', '.join(r.servers) or '-'}   "
                     f"Tools: {', '.join(r.tools) or '-'}")
        c = r.counts
        lines.append("Summary: " + "  ".join(f"{s}={c[s]}" for s in SEVERITIES))
        if not r.findings:
            lines.append("No findings.")
        for x in r.findings:
            lines.append(f"[{x.severity.upper()}] {x.check_id} {x.title} @ {x.location}")
            lines.append(f"    {x.detail}")
            lines.append(f"    Fix: {x.recommendation}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="mcp-auditor",
        description="Static, deterministic audit of MCP server configs and tool manifests.")
    p.add_argument("files", nargs="+", help="JSON config/manifest files ('-' for stdin)")
    fmt = p.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="emit JSON instead of text")
    fmt.add_argument("--sarif", action="store_true",
                     help="emit SARIF 2.1.0 (for GitHub code scanning) instead of text")
    p.add_argument("--fail-on", choices=SEVERITIES + ["never"], default="High",
                   help="minimum severity that makes the exit code 1 (default: High)")
    p.add_argument("--version", action="version", version=f"mcp-auditor {__version__}")
    args = p.parse_args(argv)

    reports: list[Report] = []
    for name in args.files:
        try:
            raw = sys.stdin.read() if name == "-" else Path(name).read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError) as e:
            print(f"error: cannot read {name}: {e}", file=sys.stderr)
            return 2
        reports.append(audit(data, source=name))

    if args.sarif:
        print(json.dumps(render_sarif(reports), indent=2))
    elif args.json:
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        print(render_text(reports), end="")

    if args.fail_on == "never":
        return 0
    threshold = SEV_RANK[args.fail_on]
    failed = any(SEV_RANK[x.severity] <= threshold
                 for r in reports for x in r.findings)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
