from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Status(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    SKIP = "skip"  # not applicable, or evidence unavailable (e.g. permission denied)


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    title: str
    status: Status
    severity: Severity
    detail: str
    remediation_shell: str | None = None
    remediation_nix: str | None = None


@dataclass(frozen=True)
class Check:
    check_id: str
    title: str
    category: str
    severity: Severity
    run: "callable"  # (Probe) -> CheckResult


_REGISTRY: list[Check] = []


def register(check: Check) -> Check:
    _REGISTRY.append(check)
    return check


def all_checks() -> list[Check]:
    return list(_REGISTRY)
