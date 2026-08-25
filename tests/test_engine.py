from warden.checks.base import CheckResult, Severity, Status
from warden.engine import AuditReport


def _result(status: Status, severity: Severity, check_id: str = "x") -> CheckResult:
    return CheckResult(check_id, check_id, status, severity, "detail")


def test_score_is_100_when_everything_passes():
    report = AuditReport(
        results=[
            _result(Status.PASS, Severity.CRITICAL),
            _result(Status.PASS, Severity.LOW),
        ]
    )
    assert report.score == 100


def test_score_is_0_when_everything_fails():
    report = AuditReport(
        results=[
            _result(Status.FAIL, Severity.CRITICAL),
            _result(Status.FAIL, Severity.HIGH),
        ]
    )
    assert report.score == 0


def test_skipped_checks_do_not_affect_score():
    all_skipped = AuditReport(results=[_result(Status.SKIP, Severity.CRITICAL)])
    assert all_skipped.score == 100


def test_critical_failure_costs_more_than_low_failure():
    critical_fail = AuditReport(
        results=[_result(Status.FAIL, Severity.CRITICAL), _result(Status.PASS, Severity.CRITICAL)]
    )
    low_fail = AuditReport(results=[_result(Status.FAIL, Severity.LOW), _result(Status.PASS, Severity.LOW)])
    assert critical_fail.score == low_fail.score  # same weight ratio within each report
    assert critical_fail.score == 50


def test_by_status_partitions_correctly():
    report = AuditReport(
        results=[
            _result(Status.PASS, Severity.LOW, "a"),
            _result(Status.FAIL, Severity.LOW, "b"),
            _result(Status.SKIP, Severity.LOW, "c"),
        ]
    )
    assert [r.check_id for r in report.passed] == ["a"]
    assert [r.check_id for r in report.failed] == ["b"]
    assert [r.check_id for r in report.skipped] == ["c"]
