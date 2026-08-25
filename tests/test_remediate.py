from warden.checks.base import CheckResult, Severity, Status
from warden.engine import AuditReport
from warden.remediate import render_nix_snippet, render_shell_script


def _failed_ssh_result() -> CheckResult:
    return CheckResult(
        "ssh-root-login",
        "sshd disallows root login",
        Status.FAIL,
        Severity.HIGH,
        "PermitRootLogin=yes",
        remediation_shell="echo fix",
        remediation_nix='services.openssh.settings.PermitRootLogin = "no";',
    )


def test_shell_script_includes_only_failed_checks_with_a_shell_fix():
    passing = CheckResult("x", "x", Status.PASS, Severity.LOW, "ok", remediation_shell="should not appear")
    report = AuditReport(results=[_failed_ssh_result(), passing])
    script = render_shell_script(report)
    assert "echo fix" in script
    assert "should not appear" not in script
    assert script.startswith("#!/usr/bin/env bash")


def test_shell_script_notes_when_nothing_to_remediate():
    report = AuditReport(results=[])
    script = render_shell_script(report)
    assert "Nothing to remediate" in script


def test_nix_snippet_includes_only_nix_remediation():
    report = AuditReport(results=[_failed_ssh_result()])
    snippet = render_nix_snippet(report)
    assert 'services.openssh.settings.PermitRootLogin = "no";' in snippet
    assert snippet.strip().startswith("#")
    assert snippet.strip().endswith("}")


def test_nix_snippet_notes_when_nothing_to_add():
    report = AuditReport(results=[])
    snippet = render_nix_snippet(report)
    assert "Nothing to add" in snippet
