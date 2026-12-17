# Performance guide — Phase 07

This document describes Airlock's performance characteristics, the knobs that
affect them, and the invariants every optimization must preserve. Measured
numbers live in `docs/benchmarks.md` (raw logs in `docs/evidence/`); this
file explains *how to use* that information.

## Performance profile

Airlock is deliberately **streaming**: file contents are never buffered whole
in memory. Peak RSS for a run is bounded by roughly

```
(concurrent workers) × (hash buffer size) + (manifest lines held in memory)
```

- Hash buffer: 256 KiB per in-flight file (`hashBufferSize` in
  `internal/checksum/checksum.go`), recycled through a `sync.Pool`.
- Manifest lines: the full sorted line set is held while verifying/parsing
  (inherent to the sorted-output and dedup guarantees); this is the dominant
  memory term for large trees (≈4.3 MB per 10,000 lines at parse time).
- With the default `-jobs 1`, hashing memory is O(1) in the number of files.
  With `-jobs n`, expect up to *n* concurrent 256 KiB buffers — measured
  `B/op` rises mildly with `-jobs 4` (see benchmarks.md §Bounded-parallel
  scaling) while throughput improves 1.6–1.7×.

## Tuning knobs

| Knob | Default | Effect |
|------|---------|--------|
| `checksum -jobs <n>` | 1 | Concurrent hashing workers. 1 = sequential (bit-identical output to all prior releases). >1 uses the bounded `mapFiles` pool; output stays sorted/deduped/byte-identical. `<1` → exit 2. |
| `verify -jobs <n>` | 1 | Same contract for verification. |
| `checksum -algo` | sha256 | SHA-512 costs ~1.9× SHA-256 per byte (measured: 1 MiB 449 µs vs 880 µs baseline-era ratio; 64 MiB 31 ms vs 58 ms). Choose sha256 unless a consumer requires sha512. |

There is deliberately **no** global config file, environment variable, or
daemon: performance tuning is a per-invocation CLI decision.

## Guidance

- **≤ a few thousand small files:** `-jobs 1` is fine; process startup and
  traversal dominate (files100 checksum ≈ 0.5 ms/op).
- **≥ 10,000 files on multi-core:** `-jobs 4` (or `nproc`) gives ~1.6× on
  this VM. Beyond ~4 workers the marginal gain flattens because the workload
  mixes CPU-bound SHA-256 with page-cache I/O and a single sorted writer.
- **Large single files (≥ 16 MiB):** throughput is SHA-256-bound; buffering or
  concurrency cannot help (measured: −0.4% at 64 MiB from the buffer fix).
- **Verification of huge manifests:** parse time scales linearly (~265 ns/line
  at 10,000 lines post-optimization); the presized dedup map avoids rehash
  growth stalls up to ~1,000 lines and beyond that the map amortizes normally.

## Invariants (do not compromise for performance)

Every optimization in this phase was accepted only after re-running the full
gate set, and none of the following may change:

1. **Determinism:** manifests and reports are sorted by path; repeated runs on
   identical input produce byte-identical output, at every `-jobs` value
   (pinned by `TestPhase7ChecksumJobsParallelDeterministic`,
   `TestPhase7VerifyJobsParallelDeterministic`, run under `-race`).
2. **Atomicity:** `-out` writes via temp file + rename, mode 0644; a manifest
   is written only when every requested file hashed successfully.
3. **Exit codes:** 0 success, 1 data/enumeration/hashing failure, 2
   config/usage error (including `-jobs < 1`).
4. **Constant-time digest comparison** in verify.
5. **Streaming:** files are never fully buffered in memory.

## Verification gates run for this phase

| Gate | Result | Evidence |
|------|--------|----------|
| `gofmt -l internal/ cmd/` | clean | — |
| `go vet ./...` | clean | — |
| `go build ./...` | OK | — |
| `go test ./...` | 5/5 ok | `docs/evidence/phase7-postopt-tests.txt` |
| `go test -race ./...` | 5/5 ok, zero races | `docs/evidence/phase7-postopt-race.txt` |
| Per-package coverage | checksum 98.6%, manifest 98.7%, walk 96.4%, report 100.0%, cmd/airlock 96.2% | matches Phase 06 baseline (96.0–100%) |
| Fuzz corpus regression | `go test ./...` includes committed fuzz fixtures | Phase 06 fixtures unchanged |

## Measurement methodology notes

- Baselines were captured **before** any production edit; the same commands
  and `-benchtime=2s -benchmem -count=1` protocol were used before and after.
- Aggregate benchmarks hid the biggest win (F1 in benchmarks.md): a pooled
  `io.CopyBuffer` looked neutral in the suite, and only in-package A/B probes
  localized the 33 KB/op allocation to the stdlib `WriterTo` fast path. When a
  benchmark number looks "fine" but allocations look wrong, probe components
  individually before concluding.
- Temporary fixture data stayed far below the 5 GiB budget: the largest tree
  is 10,000 × 4 KiB ≈ 40 MB, the largest single file 64 MiB, all inside Go
  test temp dirs that are removed automatically.

## Limitations

See `docs/benchmarks.md` §Limitations. In short: single 4-vCPU VM, warm
page cache, synthetic content; relative deltas are the reliable signal, absolute
numbers are not portable.
