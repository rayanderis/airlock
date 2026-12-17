# Security policy

Airlock is preparing its first public release. Include the exact commit or build identifier when reporting a problem.

## Reporting a vulnerability

If the repository's Security tab offers **Report a vulnerability**, use that private channel. If unavailable, open a public issue requesting a private contact method without describing the vulnerability. Wait for a private channel before sending details.

Include the affected command, operating system, expected and observed behavior, and a minimal example using synthetic files. Remove credentials, personal information, private paths, and confidential artifacts.

## Scope

Relevant reports include incorrect verification results, unexpected file access, and unsafe handling of manifests. See the [trust model](docs/trust-model.md) and [limitations](docs/limitations.md) for intended behavior.

A matching digest cannot establish that software is safe to execute. Protect the reference manifest independently of the files under review.
