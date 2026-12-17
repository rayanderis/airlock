# Release Preparation — target matrix and verification status

This file is the document referenced by `Makefile` (help target) and
`scripts/release.sh`. It records the supported target matrix, how each target
is verified, and the known limitations of cross-compilation. It never
publishes anything; publication is out of scope for this project (see
`docs/engineering-plan.md`).

## Target matrix

| Target OS | Architecture | Build | Runtime verification |
|-----------|--------------|-----|----------------------|
| linux   | amd64 | `make cross` / `scripts/release.sh` | **Runtime-verified** (native host: smoke suite, `go test -race`) |
| linux   | arm64 | `make cross` / `scripts/release.sh` | Compile-verified only |
| darwin  | amd64 | `make cross` / `scripts/release.sh` | Compile-verified only |
| darwin  | arm64 | `make cross` / `scripts/release.sh` | Compile-verified only |
| windows | amd64 | `make cross` / `scripts/release.sh` | Compile-verified only |

The matrix matches `PLATFORMS` in the `Makefile` and the target table in
`docs/engineering-plan.md` (release engineering section).

## Verification status and method

- **Compile verification (all targets):** `CGO_ENABLED=0 GOPROXY=off`
  cross-builds must succeed; `file` output confirms the expected binary
  format per target (ELF x86-64, ELF aarch64, Mach-O, PE32+).
- **Runtime verification (linux/amd64 only):** `make smoke` runs the CLI
  end-to-end (exit-code contract, manifest determinism, coreutils
  interop, tamper detection, compare semantics) on the native build, and
  `go test -race -count=1 ./... .` covers the unit/integration suites.
- **Reproducibility:** `make repro` builds the native binary twice with
  identical flags and fails unless the sha256 digests match. Tarballs use
  `--mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner` and
  `gzip -n` so archives are byte-identical across rebuilds.
- **Checksums:** `scripts/release.sh` writes `dist/SHA256SUMS.txt` in
  coreutils format; verify with `sha256sum -c` (and cross-check with
  `airlock verify -manifest`).

## Cross-compilation limitations

1. **Compile-only guarantee.** Cross-built binaries are proven to compile
   and link, not to run: this VM is linux/amd64 and cannot execute foreign
   architectures. Do not claim runtime verification for non-native targets.
2. **No cgo.** `CGO_ENABLED=0` is enforced project-wide, so binaries are
   fully static and portable within each GOOS/GOARCH pair; there are no
   platform-specific native dependencies to test.
3. **Windows.** Only the amd64 target is in the matrix; the `.exe` suffix
   is applied by the release script. Console subsystem only (no GUI).
4. **macOS.** Unsigned binaries; Gatekeeper will require manual approval or
   ad-hoc signing on the target machine. Out of scope here.

## Procedure (local, offline)

```bash
export GOROOT=$HOME/.local/airlock-go/usr/lib/go-1.22
export PATH=$GOROOT/bin:$PATH
export GOPROXY=off

make fmt-check vet test-race   # quality gates
make repro                     # byte-identical rebuild proof
make cross                     # compile all five targets
make smoke                     # native runtime suite
make release VERSION=1.2.3      # full matrix + tarballs + SHA256SUMS.txt
(cd dist && sha256sum -c SHA256SUMS.txt)
```
