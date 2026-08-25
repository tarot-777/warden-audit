from __future__ import annotations

from ..probe import Probe
from ._sshd_config import parse_sshd_config
from .base import Check, CheckResult, Severity, Status, register

_SSHD_CONFIG_PATH = "/etc/ssh/sshd_config"


def _load(probe: Probe) -> dict[str, str] | None:
    text = probe.read_file(_SSHD_CONFIG_PATH)
    if text is None:
        return None
    return parse_sshd_config(text)


def check_root_login(probe: Probe) -> CheckResult:
    directives = _load(probe)
    if directives is None:
        return CheckResult(
            "ssh-root-login",
            "sshd disallows root login",
            Status.SKIP,
            Severity.HIGH,
            f"{_SSHD_CONFIG_PATH} not found or unreadable.",
        )
    value = directives.get("permitrootlogin", "prohibit-password").lower()
    ok = value in {"no", "prohibit-password", "without-password"}
    return CheckResult(
        "ssh-root-login",
        "sshd disallows root login",
        Status.PASS if ok else Status.FAIL,
        Severity.HIGH,
        f"PermitRootLogin={value or '(unset, defaults to prohibit-password)'}",
        remediation_shell="echo 'PermitRootLogin no' | sudo tee -a /etc/ssh/sshd_config && sudo systemctl reload sshd",
        remediation_nix='services.openssh.settings.PermitRootLogin = "no";',
    )


def check_password_auth(probe: Probe) -> CheckResult:
    directives = _load(probe)
    if directives is None:
        return CheckResult(
            "ssh-password-auth",
            "sshd requires key-based authentication",
            Status.SKIP,
            Severity.HIGH,
            f"{_SSHD_CONFIG_PATH} not found or unreadable.",
        )
    value = directives.get("passwordauthentication", "yes").lower()
    ok = value == "no"
    return CheckResult(
        "ssh-password-auth",
        "sshd requires key-based authentication",
        Status.PASS if ok else Status.FAIL,
        Severity.HIGH,
        f"PasswordAuthentication={value}",
        remediation_shell="echo 'PasswordAuthentication no' | sudo tee -a /etc/ssh/sshd_config && sudo systemctl reload sshd",
        remediation_nix="services.openssh.settings.PasswordAuthentication = false;",
    )


def check_x11_forwarding(probe: Probe) -> CheckResult:
    directives = _load(probe)
    if directives is None:
        return CheckResult(
            "ssh-x11-forwarding",
            "sshd disables X11 forwarding",
            Status.SKIP,
            Severity.LOW,
            f"{_SSHD_CONFIG_PATH} not found or unreadable.",
        )
    value = directives.get("x11forwarding", "no").lower()
    ok = value == "no"
    return CheckResult(
        "ssh-x11-forwarding",
        "sshd disables X11 forwarding",
        Status.PASS if ok else Status.FAIL,
        Severity.LOW,
        f"X11Forwarding={value}",
        remediation_shell="echo 'X11Forwarding no' | sudo tee -a /etc/ssh/sshd_config && sudo systemctl reload sshd",
        remediation_nix="services.openssh.settings.X11Forwarding = false;",
    )


def check_empty_passwords(probe: Probe) -> CheckResult:
    directives = _load(probe)
    if directives is None:
        return CheckResult(
            "ssh-empty-passwords",
            "sshd rejects accounts with empty passwords",
            Status.SKIP,
            Severity.CRITICAL,
            f"{_SSHD_CONFIG_PATH} not found or unreadable.",
        )
    value = directives.get("permitemptypasswords", "no").lower()
    ok = value == "no"
    return CheckResult(
        "ssh-empty-passwords",
        "sshd rejects accounts with empty passwords",
        Status.PASS if ok else Status.FAIL,
        Severity.CRITICAL,
        f"PermitEmptyPasswords={value}",
        remediation_shell="echo 'PermitEmptyPasswords no' | sudo tee -a /etc/ssh/sshd_config && sudo systemctl reload sshd",
        remediation_nix="services.openssh.settings.PermitEmptyPasswords = false;",
    )


CHECKS = [
    register(Check("ssh-root-login", "sshd disallows root login", "ssh", Severity.HIGH, check_root_login)),
    register(
        Check(
            "ssh-password-auth",
            "sshd requires key-based authentication",
            "ssh",
            Severity.HIGH,
            check_password_auth,
        )
    ),
    register(
        Check(
            "ssh-x11-forwarding", "sshd disables X11 forwarding", "ssh", Severity.LOW, check_x11_forwarding
        )
    ),
    register(
        Check(
            "ssh-empty-passwords",
            "sshd rejects accounts with empty passwords",
            "ssh",
            Severity.CRITICAL,
            check_empty_passwords,
        )
    ),
]
