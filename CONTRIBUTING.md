# Contributing

## Development

```sh
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

CI (`.github/workflows/ci.yml`) runs the full suite on Python 3.10 and 3.12,
then runs a real `warden audit` and `warden remediate` against the CI runner
itself as a smoke test (score is not gated in CI — see the comment in the
workflow for why).

## Adding a new check

Every check is a plain function `(probe: Probe) -> CheckResult`, registered
via `register(Check(...))` at the bottom of its module (see any file under
`warden/checks/`). To add one:

1. Write the check against the `Probe` interface in `warden/probe.py` —
   never `open()` or `subprocess` directly, so it stays testable via
   `FakeProbe`.
2. Register it in the relevant `checks/*.py` module (or a new one, imported
   from `checks/__init__.py`).
3. Add both a passing-case and a failing-case test using `FakeProbe`. Add a
   skip-case test if the check can find its evidence unavailable (missing
   file, no permission, command not found).
4. If there's a real remediation, set `remediation_shell` and, if a NixOS
   option exists for it, `remediation_nix` on the `CheckResult`.
5. Update `docs/METHODOLOGY.md`'s table and note any limitation honestly —
   the documented gaps are a feature of this project, not an oversight to
   hide.

## Scope

- `warden remediate` must never execute anything — it only renders text.
  Don't add an `--apply`-style flag that runs commands without a very
  deliberate, separately-reviewed design for it.
- `summarize.py` must fail safe: if Ollama isn't reachable, return `None`
  and let the caller continue without a summary, never raise.

## Commit notes

Say what changed, and include `pytest` output or a real `warden audit` run
if you touched a check.
