"""The only place that touches the real system.

Every check receives a `Probe` instead of calling `open()` or `subprocess`
directly. `SystemProbe` reads the real machine; `FakeProbe` (in tests) hands
back canned data, so every check can be unit-tested without root, without a
real sshd_config, and without mutating anything.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class Probe:
    def read_file(self, path: str) -> str | None:
        raise NotImplementedError

    def run(self, argv: list[str]) -> CommandResult:
        raise NotImplementedError

    def path_exists(self, path: str) -> bool:
        raise NotImplementedError

    def path_mode(self, path: str) -> int | None:
        """POSIX permission bits (e.g. 0o640), or None if the path is unreadable/missing."""
        raise NotImplementedError

    def path_owner(self, path: str) -> str | None:
        raise NotImplementedError


class SystemProbe(Probe):
    """Reads the machine Warden is actually running on."""

    def read_file(self, path: str) -> str | None:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return None

    def run(self, argv: list[str]) -> CommandResult:
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=15)
            return CommandResult(proc.returncode, proc.stdout, proc.stderr)
        except (OSError, subprocess.SubprocessError) as exc:
            return CommandResult(returncode=127, stdout="", stderr=str(exc))

    def path_exists(self, path: str) -> bool:
        import os

        return os.path.exists(path)

    def path_mode(self, path: str) -> int | None:
        import os
        import stat

        try:
            return stat.S_IMODE(os.stat(path).st_mode)
        except OSError:
            return None

    def path_owner(self, path: str) -> str | None:
        import grp
        import os
        import pwd

        try:
            st = os.stat(path)
            return pwd.getpwuid(st.st_uid).pw_name
        except (OSError, KeyError):
            return None
        finally:
            _ = grp  # imported for symmetry with future group-owner support


@dataclass
class FakeProbe(Probe):
    """Test double: everything is pre-seeded, nothing touches the real filesystem."""

    files: dict[str, str] = field(default_factory=dict)
    commands: dict[tuple[str, ...], CommandResult] = field(default_factory=dict)
    modes: dict[str, int] = field(default_factory=dict)
    owners: dict[str, str] = field(default_factory=dict)

    def read_file(self, path: str) -> str | None:
        return self.files.get(path)

    def run(self, argv: list[str]) -> CommandResult:
        return self.commands.get(
            tuple(argv), CommandResult(returncode=127, stdout="", stderr="not stubbed")
        )

    def path_exists(self, path: str) -> bool:
        return path in self.files or path in self.modes

    def path_mode(self, path: str) -> int | None:
        return self.modes.get(path)

    def path_owner(self, path: str) -> str | None:
        return self.owners.get(path)
