from __future__ import annotations

from ..probe import Probe
from .base import Check, CheckResult, Severity, Status, register


def _read_sysctl(probe: Probe, proc_path: str) -> str | None:
    value = probe.read_file(proc_path)
    return value.strip() if value is not None else None


def _sysctl_check(
    check_id: str,
    title: str,
    proc_path: str,
    sysctl_key: str,
    severity: Severity,
    ok_values: set[str],
):
    def run(probe: Probe) -> CheckResult:
        value = _read_sysctl(probe, proc_path)
        if value is None:
            return CheckResult(
                check_id, title, Status.SKIP, severity, f"{proc_path} not readable (sandboxed or missing kernel)."
            )
        ok = value in ok_values
        return CheckResult(
            check_id,
            title,
            Status.PASS if ok else Status.FAIL,
            severity,
            f"{sysctl_key}={value}",
            remediation_shell=f"sudo sysctl -w {sysctl_key}={next(iter(ok_values))}",
            remediation_nix=f'boot.kernel.sysctl."{sysctl_key}" = {next(iter(ok_values))};',
        )

    return run


check_rp_filter = _sysctl_check(
    "kernel-rp-filter",
    "Reverse path filtering is enabled",
    "/proc/sys/net/ipv4/conf/all/rp_filter",
    "net.ipv4.conf.all.rp_filter",
    Severity.MEDIUM,
    {"1", "2"},
)

check_syncookies = _sysctl_check(
    "kernel-tcp-syncookies",
    "SYN cookies are enabled",
    "/proc/sys/net/ipv4/tcp_syncookies",
    "net.ipv4.tcp_syncookies",
    Severity.MEDIUM,
    {"1"},
)

check_dmesg_restrict = _sysctl_check(
    "kernel-dmesg-restrict",
    "Unprivileged users cannot read the kernel log",
    "/proc/sys/kernel/dmesg_restrict",
    "kernel.dmesg_restrict",
    Severity.LOW,
    {"1"},
)

check_kptr_restrict = _sysctl_check(
    "kernel-kptr-restrict",
    "Kernel pointers are hidden from unprivileged users",
    "/proc/sys/kernel/kptr_restrict",
    "kernel.kptr_restrict",
    Severity.LOW,
    {"1", "2"},
)


CHECKS = [
    register(
        Check(
            "kernel-rp-filter",
            "Reverse path filtering is enabled",
            "kernel",
            Severity.MEDIUM,
            check_rp_filter,
        )
    ),
    register(
        Check(
            "kernel-tcp-syncookies",
            "SYN cookies are enabled",
            "kernel",
            Severity.MEDIUM,
            check_syncookies,
        )
    ),
    register(
        Check(
            "kernel-dmesg-restrict",
            "Unprivileged users cannot read the kernel log",
            "kernel",
            Severity.LOW,
            check_dmesg_restrict,
        )
    ),
    register(
        Check(
            "kernel-kptr-restrict",
            "Kernel pointers are hidden from unprivileged users",
            "kernel",
            Severity.LOW,
            check_kptr_restrict,
        )
    ),
]
