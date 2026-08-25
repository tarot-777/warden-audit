from warden.checks.accounts import (
    check_no_empty_passwords,
    check_password_max_age,
    check_single_uid_zero,
)
from warden.checks.base import Status
from warden.probe import FakeProbe


def test_single_uid_zero_passes_for_normal_passwd():
    passwd = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
    probe = FakeProbe(files={"/etc/passwd": passwd})
    assert check_single_uid_zero(probe).status == Status.PASS


def test_single_uid_zero_fails_when_a_second_account_shares_uid_0():
    passwd = "root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0::/home/backdoor:/bin/bash\n"
    probe = FakeProbe(files={"/etc/passwd": passwd})
    result = check_single_uid_zero(probe)
    assert result.status == Status.FAIL
    assert "backdoor" in result.detail


def test_no_empty_passwords_passes_when_all_hashed():
    shadow = "root:$6$hash:::::::\nalice:$6$hash:::::::\n"
    probe = FakeProbe(files={"/etc/shadow": shadow})
    assert check_no_empty_passwords(probe).status == Status.PASS


def test_no_empty_passwords_fails_on_empty_field():
    shadow = "root:$6$hash:::::::\nalice::::::::\n"
    probe = FakeProbe(files={"/etc/shadow": shadow})
    result = check_no_empty_passwords(probe)
    assert result.status == Status.FAIL
    assert "alice" in result.detail


def test_no_empty_passwords_skips_without_root():
    probe = FakeProbe()
    assert check_no_empty_passwords(probe).status == Status.SKIP


def test_password_max_age_passes_within_bound():
    probe = FakeProbe(files={"/etc/login.defs": "PASS_MAX_DAYS   90\n"})
    assert check_password_max_age(probe).status == Status.PASS


def test_password_max_age_fails_when_unbounded():
    probe = FakeProbe(files={"/etc/login.defs": "PASS_MAX_DAYS   99999\n"})
    assert check_password_max_age(probe).status == Status.FAIL


def test_password_max_age_fails_when_unset():
    probe = FakeProbe(files={"/etc/login.defs": "# nothing set here\n"})
    assert check_password_max_age(probe).status == Status.FAIL
