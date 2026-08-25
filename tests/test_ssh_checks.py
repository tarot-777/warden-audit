from warden.checks.base import Status
from warden.checks.ssh import (
    check_empty_passwords,
    check_password_auth,
    check_root_login,
    check_x11_forwarding,
)
from warden.probe import FakeProbe

HARDENED_CONFIG = """
PermitRootLogin no
PasswordAuthentication no
X11Forwarding no
PermitEmptyPasswords no
"""

WEAK_CONFIG = """
PermitRootLogin yes
PasswordAuthentication yes
X11Forwarding yes
PermitEmptyPasswords yes
"""


def _probe_with(config: str) -> FakeProbe:
    return FakeProbe(files={"/etc/ssh/sshd_config": config})


def test_hardened_config_passes_every_check():
    probe = _probe_with(HARDENED_CONFIG)
    assert check_root_login(probe).status == Status.PASS
    assert check_password_auth(probe).status == Status.PASS
    assert check_x11_forwarding(probe).status == Status.PASS
    assert check_empty_passwords(probe).status == Status.PASS


def test_weak_config_fails_every_check():
    probe = _probe_with(WEAK_CONFIG)
    assert check_root_login(probe).status == Status.FAIL
    assert check_password_auth(probe).status == Status.FAIL
    assert check_x11_forwarding(probe).status == Status.FAIL
    assert check_empty_passwords(probe).status == Status.FAIL


def test_missing_config_skips_rather_than_fails():
    probe = FakeProbe()
    assert check_root_login(probe).status == Status.SKIP


def test_prohibit_password_counts_as_root_login_disabled():
    probe = _probe_with("PermitRootLogin prohibit-password\n")
    assert check_root_login(probe).status == Status.PASS


def test_first_directive_wins_matching_sshd_semantics():
    # sshd itself uses the first value seen for a duplicated keyword.
    probe = _probe_with("PermitRootLogin no\nPermitRootLogin yes\n")
    assert check_root_login(probe).status == Status.PASS
