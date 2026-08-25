from __future__ import annotations

from ..probe import Probe
from .base import Check, CheckResult, Severity, Status, register


def check_shadow_permissions(probe: Probe) -> CheckResult:
    path = "/etc/shadow"
    if not probe.path_exists(path):
        return CheckResult(
            "fs-shadow-perms", "/etc/shadow is not world-readable", Status.SKIP, Severity.CRITICAL, "not present"
        )
    mode = probe.path_mode(path)
    if mode is None:
        return CheckResult(
            "fs-shadow-perms",
            "/etc/shadow is not world-readable",
            Status.SKIP,
            Severity.CRITICAL,
            "permission denied reading file mode (run Warden as root for this check)",
        )
    world_readable = bool(mode & 0o004)
    group_writable = bool(mode & 0o020)
    world_writable = bool(mode & 0o002)
    ok = not (world_readable or group_writable or world_writable)
    return CheckResult(
        "fs-shadow-perms",
        "/etc/shadow is not world-readable",
        Status.PASS if ok else Status.FAIL,
        Severity.CRITICAL,
        f"mode={oct(mode)}",
        remediation_shell="sudo chmod 640 /etc/shadow",
    )


def check_passwd_not_world_writable(probe: Probe) -> CheckResult:
    path = "/etc/passwd"
    if not probe.path_exists(path):
        return CheckResult(
            "fs-passwd-perms",
            "/etc/passwd is not world-writable",
            Status.SKIP,
            Severity.CRITICAL,
            "not present",
        )
    mode = probe.path_mode(path)
    if mode is None:
        return CheckResult(
            "fs-passwd-perms",
            "/etc/passwd is not world-writable",
            Status.SKIP,
            Severity.CRITICAL,
            "permission denied reading file mode",
        )
    ok = not bool(mode & 0o002)
    return CheckResult(
        "fs-passwd-perms",
        "/etc/passwd is not world-writable",
        Status.PASS if ok else Status.FAIL,
        Severity.CRITICAL,
        f"mode={oct(mode)}",
        remediation_shell="sudo chmod 644 /etc/passwd",
    )


def check_ssh_host_key_permissions(probe: Probe) -> CheckResult:
    path = "/etc/ssh/ssh_host_rsa_key"
    if not probe.path_exists(path):
        return CheckResult(
            "fs-ssh-hostkey-perms",
            "SSH host private key is not group/world-readable",
            Status.SKIP,
            Severity.HIGH,
            "no RSA host key present (may be using ed25519 only, which is fine)",
        )
    mode = probe.path_mode(path)
    if mode is None:
        return CheckResult(
            "fs-ssh-hostkey-perms",
            "SSH host private key is not group/world-readable",
            Status.SKIP,
            Severity.HIGH,
            "permission denied reading file mode",
        )
    ok = (mode & 0o077) == 0
    return CheckResult(
        "fs-ssh-hostkey-perms",
        "SSH host private key is not group/world-readable",
        Status.PASS if ok else Status.FAIL,
        Severity.HIGH,
        f"mode={oct(mode)}",
        remediation_shell="sudo chmod 600 /etc/ssh/ssh_host_rsa_key",
    )


CHECKS = [
    register(
        Check(
            "fs-shadow-perms",
            "/etc/shadow is not world-readable",
            "filesystem",
            Severity.CRITICAL,
            check_shadow_permissions,
        )
    ),
    register(
        Check(
            "fs-passwd-perms",
            "/etc/passwd is not world-writable",
            "filesystem",
            Severity.CRITICAL,
            check_passwd_not_world_writable,
        )
    ),
    register(
        Check(
            "fs-ssh-hostkey-perms",
            "SSH host private key is not group/world-readable",
            "filesystem",
            Severity.HIGH,
            check_ssh_host_key_permissions,
        )
    ),
]
