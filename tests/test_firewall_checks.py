from warden.checks.base import Status
from warden.checks.firewall import check_firewall_active
from warden.probe import CommandResult, FakeProbe


def _probe(active_service: str | None) -> FakeProbe:
    commands = {("systemctl", "--version"): CommandResult(0, "systemd 255\n", "")}
    for service in ["firewalld", "ufw", "nftables", "iptables"]:
        status = "active\n" if service == active_service else "inactive\n"
        commands[("systemctl", "is-active", service)] = CommandResult(
            0 if service == active_service else 3, status, ""
        )
    return FakeProbe(commands=commands)


def test_passes_when_nftables_is_active():
    assert check_firewall_active(_probe("nftables")).status == Status.PASS


def test_fails_when_nothing_is_active():
    assert check_firewall_active(_probe(None)).status == Status.FAIL


def test_skips_when_systemctl_is_unavailable():
    probe = FakeProbe()  # no commands stubbed at all -> CommandResult(127, ...)
    assert check_firewall_active(probe).status == Status.SKIP
