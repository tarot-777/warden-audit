from __future__ import annotations

import re

from ..probe import Probe
from .base import Check, CheckResult, Severity, Status, register


def check_single_uid_zero(probe: Probe) -> CheckResult:
    text = probe.read_file("/etc/passwd")
    if text is None:
        return CheckResult(
            "acct-single-root",
            "Only one account has UID 0",
            Status.SKIP,
            Severity.CRITICAL,
            "/etc/passwd not readable",
        )
    uid_zero_users = []
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) >= 3 and fields[2] == "0":
            uid_zero_users.append(fields[0])
    ok = uid_zero_users == ["root"]
    return CheckResult(
        "acct-single-root",
        "Only one account has UID 0",
        Status.PASS if ok else Status.FAIL,
        Severity.CRITICAL,
        f"UID 0 accounts: {', '.join(uid_zero_users) or '(none found — unusual)'}",
    )


def check_no_empty_passwords(probe: Probe) -> CheckResult:
    text = probe.read_file("/etc/shadow")
    if text is None:
        return CheckResult(
            "acct-no-empty-passwords",
            "No account has an empty password field",
            Status.SKIP,
            Severity.CRITICAL,
            "/etc/shadow not readable (run Warden as root for this check)",
        )
    empty = []
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) >= 2 and fields[1] == "":
            empty.append(fields[0])
    ok = not empty
    return CheckResult(
        "acct-no-empty-passwords",
        "No account has an empty password field",
        Status.PASS if ok else Status.FAIL,
        Severity.CRITICAL,
        f"accounts with empty password field: {', '.join(empty) or 'none'}",
        remediation_shell="sudo passwd -l <account>  # lock each listed account, or set a real password",
    )


def check_password_max_age(probe: Probe) -> CheckResult:
    text = probe.read_file("/etc/login.defs")
    if text is None:
        return CheckResult(
            "acct-password-max-age",
            "Default password max age is bounded",
            Status.SKIP,
            Severity.MEDIUM,
            "/etc/login.defs not readable",
        )
    match = re.search(r"^\s*PASS_MAX_DAYS\s+(\d+)", text, re.MULTILINE)
    if not match:
        return CheckResult(
            "acct-password-max-age",
            "Default password max age is bounded",
            Status.FAIL,
            Severity.MEDIUM,
            "PASS_MAX_DAYS is not set in /etc/login.defs",
            remediation_shell="echo 'PASS_MAX_DAYS 365' | sudo tee -a /etc/login.defs",
        )
    days = int(match.group(1))
    ok = 0 < days <= 365
    return CheckResult(
        "acct-password-max-age",
        "Default password max age is bounded",
        Status.PASS if ok else Status.FAIL,
        Severity.MEDIUM,
        f"PASS_MAX_DAYS={days}",
        remediation_shell="sudo sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 365/' /etc/login.defs",
    )


CHECKS = [
    register(
        Check(
            "acct-single-root", "Only one account has UID 0", "accounts", Severity.CRITICAL, check_single_uid_zero
        )
    ),
    register(
        Check(
            "acct-no-empty-passwords",
            "No account has an empty password field",
            "accounts",
            Severity.CRITICAL,
            check_no_empty_passwords,
        )
    ),
    register(
        Check(
            "acct-password-max-age",
            "Default password max age is bounded",
            "accounts",
            Severity.MEDIUM,
            check_password_max_age,
        )
    ),
]
