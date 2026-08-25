"""Importing this package registers every built-in check."""

from . import accounts, filesystem, firewall, kernel, ssh  # noqa: F401
from .base import Check, CheckResult, Severity, Status, all_checks

__all__ = ["Check", "CheckResult", "Severity", "Status", "all_checks"]
