from warden.checks.base import Status
from warden.checks.kernel import (
    check_dmesg_restrict,
    check_kptr_restrict,
    check_rp_filter,
    check_syncookies,
)
from warden.probe import FakeProbe


def test_passes_when_sysctls_are_hardened():
    probe = FakeProbe(
        files={
            "/proc/sys/net/ipv4/conf/all/rp_filter": "1\n",
            "/proc/sys/net/ipv4/tcp_syncookies": "1\n",
            "/proc/sys/kernel/dmesg_restrict": "1\n",
            "/proc/sys/kernel/kptr_restrict": "2\n",
        }
    )
    assert check_rp_filter(probe).status == Status.PASS
    assert check_syncookies(probe).status == Status.PASS
    assert check_dmesg_restrict(probe).status == Status.PASS
    assert check_kptr_restrict(probe).status == Status.PASS


def test_fails_when_sysctls_are_permissive():
    probe = FakeProbe(
        files={
            "/proc/sys/net/ipv4/conf/all/rp_filter": "0\n",
            "/proc/sys/net/ipv4/tcp_syncookies": "0\n",
            "/proc/sys/kernel/dmesg_restrict": "0\n",
            "/proc/sys/kernel/kptr_restrict": "0\n",
        }
    )
    assert check_rp_filter(probe).status == Status.FAIL
    assert check_syncookies(probe).status == Status.FAIL
    assert check_dmesg_restrict(probe).status == Status.FAIL
    assert check_kptr_restrict(probe).status == Status.FAIL


def test_skips_when_proc_sys_unavailable():
    probe = FakeProbe()
    result = check_rp_filter(probe)
    assert result.status == Status.SKIP
