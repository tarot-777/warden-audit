from __future__ import annotations

from ..probe import Probe
from .base import Check, CheckResult, Severity, Status, register

# Any one of these being active is treated as "a firewall is managing this
# host" — which one is correct depends on the distro, so Warden checks all
# of them rather than assuming.
_CANDIDATE_SERVICES = ["firewalld", "ufw", "nftables", "iptables"]


def check_firewall_active(probe: Probe) -> CheckResult:
    if not probe.run(["systemctl", "--version"]).ok:
        return CheckResult(
            "firewall-active",
            "A host firewall is active",
            Status.SKIP,
            Severity.HIGH,
            "systemctl not available — check firewall status manually (e.g. `nft list ruleset`).",
        )

    active = [
        service
        for service in _CANDIDATE_SERVICES
        if probe.run(["systemctl", "is-active", service]).stdout.strip() == "active"
    ]

    ok = bool(active)
    return CheckResult(
        "firewall-active",
        "A host firewall is active",
        Status.PASS if ok else Status.FAIL,
        Severity.HIGH,
        f"active: {', '.join(active) or 'none'} (checked: {', '.join(_CANDIDATE_SERVICES)})",
        remediation_shell="sudo systemctl enable --now nftables   # or ufw/firewalld, whichever your distro ships",
        remediation_nix="networking.firewall.enable = true;",
    )


CHECKS = [
    register(
        Check("firewall-active", "A host firewall is active", "firewall", Severity.HIGH, check_firewall_active)
    ),
]
