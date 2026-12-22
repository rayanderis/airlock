# Airlock Trust Model

Phase 3 deliverable: the trust assumptions and limitations of
checksum-based integrity verification, as required by the engineering
plan. Read this before treating an Airlock PASS as evidence of anything.

## What a PASS proves

- The bytes on disk right now hash to the digests listed in the manifest,
  using SHA-256 or SHA-512.
- Nothing about who produced the manifest, who produced the files, or
  whether both were produced together.

## What a PASS does not prove

- **Authenticity.** A checksum detects corruption, not authorship. Anyone
  who can modify the files can also rewrite the manifest to match. Without
  publisher signatures, a PASS says nothing about origin.
- **Provenance.** Airlock does not verify build reproducibility, attestation,
  or supply-chain lineage.
- **Absence of tampering windows.** Verification is a point-in-time read.
  A file can be swapped after verification (TOCTOU). Re-verify at the
  moment of use for high-assurance flows.

## Trust assumptions

1. The manifest is trusted as the statement of expected content. Airlock
   validates its shape (hex length, canonical relative paths, no traversal,
   no control characters, no duplicate paths) but cannot validate its truth.
2. The filesystem behaves per POSIX. Symlinks to regular files are followed
   to target content (matching coreutils sha256sum); symlinks to directories
   are enumerated as single entries and never traversed, so loops cannot
   cause infinite recursion; FIFOs and device files are skipped deliberately
   because opening them can block or cause side effects.
3. The operator runs as a non-root user. Permission errors surface as
   explicit failures; Airlock never escalates or works around them.
4. Digest algorithms SHA-256 and SHA-512 are adequate against accidental
   corruption and collision resistance for integrity checking. They are not
   a substitute for signatures when the adversary controls the manifest.

## Explicit limits (resource exhaustion prevention)

- Manifest lines are capped at 1 MiB by the parser scanner; longer lines
  fail loudly rather than growing memory without bound.
- Parsing is streaming (line-oriented); memory is proportional to the number
  of entries, not to any single record beyond the cap.
- Enumeration is deterministic and sorted; two runs over an unchanged tree
  produce byte-identical output, which makes diffs meaningful.

## Failure philosophy

Errors never silently produce a successful result. Data problems (mismatch,
missing file, bad or unreadable manifest, unexpected file in strict mode)
exit 1; usage and write failures exit 2. Partial or truncated manifests are
prevented by atomic writes (temp file plus rename in the destination
directory): an interrupted run cannot leave a half-written manifest at the
final path.

## Known limitations and future work

- No publisher signature verification, SBOM analysis, policy engine, or
  provenance/attestation support yet (see docs/current-state.md roadmap).
- No file locking: concurrent writers during verification are not detected.
- Path confinement relies on manifest validation plus the -root join; absolute
  manifest paths for the host OS are accepted by design for interoperability,
  including slash-separated drive paths on Windows. They are not confined
  to the verification root, so review them before verifying untrusted input.
