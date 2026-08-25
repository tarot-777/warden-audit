# Security Policy

Warden audits hosts for hardening gaps, so a bug that makes it *misreport* a
finding (a false PASS on something actually insecure) is a security issue in
its own right, not just a functional one — please report those the same way
as any other vulnerability.

## Reporting

Use GitHub's private vulnerability reporting for this repository
(**Security → Report a vulnerability** in the repo's sidebar). Please
don't open a public issue with exploit details or a false-PASS finding
before there's a fix — a bug in an audit tool is exactly the kind of thing
that's actionable against anyone still running the old version.

## Scope

In scope: any check in `warden/checks/` reporting an incorrect status,
`warden/remediate.py` generating a command that doesn't do what it claims,
or `warden/probe.py`'s `SystemProbe` reading the wrong thing.

Out of scope: the target host's own vulnerabilities that Warden doesn't
claim to check for — see `docs/METHODOLOGY.md` for exactly what's covered
and what isn't.
