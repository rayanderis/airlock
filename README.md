# Airlock

Verify a software bundle offline and see exactly which files changed.

Airlock is a Go command-line tool for creating SHA-256 or SHA-512 manifests, checking a directory against a trusted manifest, and comparing two snapshots. It reads files without running their contents.

## Try it in a minute

From the project root with Go 1.22 or later and a POSIX shell, run this example in a temporary directory. It leaves your project files untouched.

```sh
(
  set -eu
  demo=$(mktemp -d)
  go build -o "$demo/airlock" ./cmd/airlock
  cd "$demo"
  mkdir bundle
  printf 'original\n' > bundle/app.bin
  ./airlock checksum -dir bundle -out before.sums
  ./airlock verify -manifest before.sums -root bundle -strict

  printf 'modified\n' >> bundle/app.bin
  printf 'new file\n' > bundle/extra.txt
  ./airlock checksum -dir bundle -out after.sums
  ./airlock compare before.sums after.sums
)
```

The first check should succeed. The comparison should identify a changed `app.bin` and an added `extra.txt`, then exit with status 1 because the snapshots differ.

## Choose a command

| Goal | Command |
| --- | --- |
| Record a file's checksum | `airlock checksum -out SHA256SUMS app.bin` |
| Check listed files | `airlock verify -manifest SHA256SUMS -root .` |
| Also flag unexpected files | `airlock verify -manifest before.sums -root bundle -strict` |
| Find added, removed, and changed entries | `airlock compare before.sums after.sums` |

Use `airlock help checksum` for algorithm and exclusion options. Keep manifests outside the directory being checked in strict mode.

**Exit codes** — 0 means success or identical snapshots. 1 indicates a verification failure or a difference. 2 indicates a usage or internal error. Diagnostics go to stderr.

## What a match means

A match tells you the file agrees with the reference digest. Obtain that reference from a trusted source. Someone who can replace both the file and its manifest can make them agree. Airlock does not authenticate publishers, verify digital signatures, or scan for malware. Checks run on demand.

## Documentation

[Installation](docs/installation.md) · [CLI reference](docs/cli.md) · [Trust model](docs/trust-model.md) · [Limitations](docs/limitations.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

[MIT license](LICENSE) · Copyright © 2026 [rayanderis](https://github.com/rayanderis)
