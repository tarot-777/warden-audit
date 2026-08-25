"""warden command-line entry point."""

from __future__ import annotations

import argparse
import socket
import sys
from pathlib import Path

from .engine import run_audit
from .probe import SystemProbe
from .remediate import render_nix_snippet, render_shell_script
from .report import render_markdown


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="warden", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    audit_p = sub.add_parser("audit", help="Run every check and print/save a Markdown report")
    audit_p.add_argument("-o", "--output", type=Path, help="Write the report to a file instead of stdout")
    audit_p.add_argument(
        "--summarize",
        action="store_true",
        help="Add an AI-generated executive summary via a local Ollama server (skipped if unreachable)",
    )
    audit_p.add_argument("--summarize-model", default="llama3.1:8b")

    remediate_p = sub.add_parser(
        "remediate", help="Print (never run) a remediation script for everything that failed"
    )
    remediate_p.add_argument(
        "--nix", action="store_true", help="Emit a NixOS module snippet instead of a shell script"
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    probe = SystemProbe()
    report = run_audit(probe)

    if args.command == "audit":
        summary = None
        if args.summarize:
            from .summarize import summarize

            summary = summarize(report, model=args.summarize_model)
            if summary is None:
                print(
                    "note: --summarize requested but no local Ollama server was reachable; "
                    "continuing without an executive summary.",
                    file=sys.stderr,
                )

        markdown = render_markdown(report, hostname=socket.gethostname(), summary=summary)
        if args.output:
            args.output.write_text(markdown)
            print(f"Wrote report to {args.output} (score {report.score}/100)")
        else:
            print(markdown)
        return 0 if report.score >= 70 else 1

    if args.command == "remediate":
        text = render_nix_snippet(report) if args.nix else render_shell_script(report)
        print(text)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
