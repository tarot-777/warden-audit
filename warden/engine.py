"""Runs every registered check against a probe and scores the result."""

from __future__ import annotations

from dataclasses import dataclass

from .checks import CheckResult, Severity, Status, all_checks
from .probe import Probe

# Higher-severity failures cost more points. A perfect run scores 100; any
# CRITICAL failure alone drops it well below a "pass" threshold you'd want to
# show a client.
_SEVERITY_WEIGHT = {
    Severity.LOW: 2,
    Severity.MEDIUM: 5,
    Severity.HIGH: 10,
    Severity.CRITICAL: 20,
}


@dataclass
class AuditReport:
    results: list[CheckResult]

    @property
    def score(self) -> int:
        max_points = sum(_SEVERITY_WEIGHT[r.severity] for r in self.results if r.status != Status.SKIP)
        if max_points == 0:
            return 100
        lost = sum(
            _SEVERITY_WEIGHT[r.severity] for r in self.results if r.status == Status.FAIL
        )
        return max(0, round(100 * (max_points - lost) / max_points))

    def by_status(self, status: Status) -> list[CheckResult]:
        return [r for r in self.results if r.status == status]

    @property
    def passed(self) -> list[CheckResult]:
        return self.by_status(Status.PASS)

    @property
    def failed(self) -> list[CheckResult]:
        return self.by_status(Status.FAIL)

    @property
    def skipped(self) -> list[CheckResult]:
        return self.by_status(Status.SKIP)


def run_audit(probe: Probe) -> AuditReport:
    results = [check.run(probe) for check in all_checks()]
    return AuditReport(results=results)
