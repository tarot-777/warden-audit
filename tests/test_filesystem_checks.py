from warden.checks.base import Status
from warden.checks.filesystem import (
    check_passwd_not_world_writable,
    check_shadow_permissions,
    check_ssh_host_key_permissions,
)
from warden.probe import FakeProbe


def test_shadow_permissions_pass_when_locked_down():
    probe = FakeProbe(modes={"/etc/shadow": 0o640})
    assert check_shadow_permissions(probe).status == Status.PASS


def test_shadow_permissions_fail_when_world_readable():
    probe = FakeProbe(modes={"/etc/shadow": 0o644})
    assert check_shadow_permissions(probe).status == Status.FAIL


def test_shadow_permissions_skip_when_mode_unreadable():
    probe = FakeProbe()
    assert check_shadow_permissions(probe).status == Status.SKIP


def test_passwd_fails_when_world_writable():
    probe = FakeProbe(modes={"/etc/passwd": 0o646})
    assert check_passwd_not_world_writable(probe).status == Status.FAIL


def test_passwd_passes_with_normal_permissions():
    probe = FakeProbe(modes={"/etc/passwd": 0o644})
    assert check_passwd_not_world_writable(probe).status == Status.PASS


def test_ssh_host_key_skips_when_only_ed25519_present():
    probe = FakeProbe()
    result = check_ssh_host_key_permissions(probe)
    assert result.status == Status.SKIP


def test_ssh_host_key_fails_when_group_readable():
    probe = FakeProbe(modes={"/etc/ssh/ssh_host_rsa_key": 0o640})
    assert check_ssh_host_key_permissions(probe).status == Status.FAIL


def test_ssh_host_key_passes_when_owner_only():
    probe = FakeProbe(modes={"/etc/ssh/ssh_host_rsa_key": 0o600})
    assert check_ssh_host_key_permissions(probe).status == Status.PASS
