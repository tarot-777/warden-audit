from warden.checks.base import CheckResult, Severity, Status
from warden.engine import AuditReport
from warden.report import render_markdown


def test_render_markdown_includes_score_and_failed_detail():
    report = AuditReport(
        results=[
            CheckResult(
                "ssh-root-login",
                "sshd disallows root login",
                Status.FAIL,
                Severity.HIGH,
                "PermitRootLogin=yes",
                remediation_shell="fix it",
                remediation_nix="services.openssh.settings.PermitRootLogin = \"no\";",
            ),
            CheckResult("acct-single-root", "Only one account has UID 0", Status.PASS, Severity.CRITICAL, "ok"),
        ]
    )
    markdown = render_markdown(report, hostname="testhost")

    assert "testhost" in markdown
    assert f"{report.score}/100" in markdown
    assert "sshd disallows root login" in markdown
    assert "fix it" in markdown
    assert "PermitRootLogin" in markdown


def test_render_markdown_includes_executive_summary_when_given():
    report = AuditReport(results=[])
    markdown = render_markdown(report, hostname="h", summary="Everything looks fine.")
    assert "Executive summary" in markdown
    assert "Everything looks fine." in markdown
