"""Renders an AuditReport as Markdown suitable for handing to a client."""

from __future__ import annotations

from datetime import datetime, timezone

from .checks import Status
from .engine import AuditReport

_STATUS_ICON = {Status.PASS: "PASS", Status.FAIL: "FAIL", Status.SKIP: "SKIP"}


def render_markdown(report: AuditReport, hostname: str, summary: str | None = None) -> str:
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# Warden hardening audit — {hostname}",
        "",
        f"Generated {generated} · Score **{report.score}/100** "
        f"({len(report.passed)} passed, {len(report.failed)} failed, {len(report.skipped)} skipped)",
        "",
    ]

    if summary:
        lines += ["## Executive summary", "", summary, ""]

    if report.failed:
        lines += ["## Failed checks", ""]
        for result in sorted(report.failed, key=lambda r: r.severity.value, reverse=True):
            lines.append(f"### [{result.severity.value.upper()}] {result.title}")
            lines.append(f"- **Detail:** {result.detail}")
            if result.remediation_shell:
                lines.append(f"- **Shell remediation:** `{result.remediation_shell}`")
            if result.remediation_nix:
                lines.append(f"- **NixOS remediation:** `{result.remediation_nix}`")
            lines.append("")

    lines += ["## All checks", "", "| Status | Severity | Check | Detail |", "|---|---|---|---|"]
    for result in report.results:
        lines.append(
            f"| {_STATUS_ICON[result.status]} | {result.severity.value} | {result.title} | {result.detail} |"
        )

    return "\n".join(lines) + "\n"
