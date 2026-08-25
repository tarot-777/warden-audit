# Methodology

Warden's checks are inspired by CIS Benchmark-style categories (SSH, kernel
network hardening, account policy, filesystem permissions, firewall
presence). **Warden is not a CIS-certified scanner and does not implement the
full CIS Benchmark for any distribution.** Treat a high score as "the basics
are covered," not as a compliance certification — see the checklist below for
exactly what is and isn't covered.

## What each category checks

| Category | Checks | Notes |
|---|---|---|
| `ssh` | Root login, password auth, X11 forwarding, empty passwords | Parses only top-level `sshd_config` directives — stops at the first `Match` block (see below). |
| `kernel` | `rp_filter`, TCP SYN cookies, `dmesg_restrict`, `kptr_restrict` | Read directly from `/proc/sys/...`, not `sysctl -a`, so it works identically in a container that has `/proc` mounted. |
| `filesystem` | `/etc/shadow` and `/etc/passwd` permissions, SSH host key permissions | Permission-bit checks only; doesn't inspect ACLs or extended attributes. |
| `accounts` | Duplicate UID 0, empty password fields, password max age | Empty-password and UID checks need read access to `/etc/shadow` — run as root, or these checks report `SKIP` rather than a false pass. |
| `firewall` | Whether any of firewalld/ufw/nftables/iptables is the active systemd service | Doesn't inspect the actual ruleset (a firewall service being "active" with a wide-open default-allow policy still passes) — that's a known gap, not a hidden one. |

## Known limitations

- **`sshd_config` parsing stops at `Match`.** A `Match` block can override
  any of the checked directives conditionally (by user, group, or address).
  Warden only evaluates the top-level (global) directives, because safely
  evaluating conditional blocks requires knowing the connecting user/address,
  which a static audit doesn't have. If your hardening lives entirely inside
  a `Match` block, Warden will under-report it as failing.
- **Firewall check doesn't inspect the ruleset.** "Active" only means the
  systemd unit is running, not that the default policy is deny-by-default.
- **No network-facing checks.** Warden audits local configuration; it is not
  a port scanner or a vulnerability scanner, and doesn't touch the network
  beyond an optional loopback call to Ollama for `--summarize`.
- **Score is a weighted heuristic, not a standard.** `SEVERITY_WEIGHT` in
  `warden/engine.py` is a simple, documented point system (critical=20,
  high=10, medium=5, low=2) — adjust it if your risk model differs.

## Why checks take a `Probe` instead of reading files directly

Every check function's signature is `(probe: Probe) -> CheckResult`. Real
runs use `SystemProbe`, which reads the actual filesystem and runs real
commands. The test suite uses `FakeProbe`, which returns pre-seeded data —
so every check is unit-tested without root, without a real `sshd_config`,
and without touching the machine running the tests at all. See
`warden/probe.py` and any file under `tests/`.
