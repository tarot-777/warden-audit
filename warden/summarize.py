"""Optional: turn a raw findings list into a plain-English executive summary.

Uses a local Ollama server only (http://127.0.0.1:11434 by default) — the
same "nothing leaves the machine" posture as the audit itself, which matters
if the findings describe a client's actual attack surface. If Ollama isn't
reachable, callers should fall back to the Markdown table alone; this module
never raises for that case, it returns None.
"""

from __future__ import annotations

import requests

from .engine import AuditReport

_SYSTEM_PROMPT = """You write short, plain-English executive summaries of Linux \
hardening audit results for a non-technical stakeholder (a practice owner, not \
an engineer). Two to four sentences. State the overall risk level, name the \
one or two most important failures in plain language, and say what fixing \
them buys the business. Do not use jargon like "sysctl" or "CIS" without \
explaining it in the same sentence. Do not invent findings that weren't given \
to you."""


def _findings_text(report: AuditReport) -> str:
    lines = []
    for result in report.failed:
        lines.append(f"- [{result.severity.value}] {result.title}: {result.detail}")
    return "\n".join(lines) or "No failed checks."


def summarize(
    report: AuditReport,
    base_url: str = "http://127.0.0.1:11434",
    model: str = "llama3.1:8b",
    timeout_seconds: float = 60.0,
) -> str | None:
    try:
        resp = requests.post(
            f"{base_url}/api/chat",
            json={
                "model": model,
                "stream": False,
                "messages": [
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {
                        "role": "user",
                        "content": (
                            f"Score: {report.score}/100. "
                            f"{len(report.failed)} failed, {len(report.passed)} passed.\n\n"
                            f"Findings:\n{_findings_text(report)}"
                        ),
                    },
                ],
            },
            timeout=timeout_seconds,
        )
        resp.raise_for_status()
        return resp.json()["message"]["content"]
    except requests.RequestException:
        return None
