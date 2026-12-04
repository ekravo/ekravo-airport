# Security policy

## Supported versions

Airport is pre-1.0. Only the latest minor release receives security fixes; an
older minor is expected to upgrade. Today the workspace version is `0.1.0`, so
`0.1.x` is the supported line.

| Version | Supported |
| --- | --- |
| 0.1.x (latest minor) | Yes |
| Older minors | No — upgrade to the latest minor |

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability.

Report it privately through GitHub's private vulnerability reporting on
`ekravo/ekravo-airport` (Security → Report a vulnerability). That route requires
private vulnerability reporting to be enabled on the repository; if the button
is not there, email `security@ekravo.com` instead. Do not include exploit details
in a public issue, pull request, or discussion.

## What to include

- The affected version or commit.
- A description of the impact.
- Reproduction steps or a proof of concept.
- Any suggested fix.

## What to expect

We aim to acknowledge within three business days. For confirmed issues we
publish a fix and an advisory. We do not commit to a disclosure deadline in
advance; we will agree one with you once the report is triaged.

## In scope

- Authentication and authorization bypasses.
- Cross-account device or message access.
- Credential, ticket, or pairing-code weaknesses.
- Denial of service through unbounded resource use.
- Payload or secret leakage through logs, errors, or URLs.
- Flaws in the E2EE construction or its interoperability.

## Out of scope

- A device that intentionally exposes dangerous events (a remote shell built on
  top of Airport).
- Compromise of the host, the database, or the operator's `.env`.
- Missing hardening that is documented as an operator responsibility.
- Denial of service from an attacker with unlimited bandwidth against a
  single-node deployment beyond the documented limits.

See [docs/security.md](docs/security.md) for the threat model.
