# Airlock usage examples

Every command and exit code shown below was executed against synthetic
fixtures on the development machine (go1.22.2, linux/amd64); outputs are
verbatim transcripts. All examples run offline and non-interactively.

## Path semantics (read this first)

`airlock checksum` records each input path **exactly as given on the command
line** (normalized). `airlock verify -root <dir>` resolves manifest-relative
paths against `<dir>`. So the manifest's paths and `-root` must agree:

- Manifest generated from `checksum dl/app.bin` (run in the parent
  directory) contains `dl/app.bin`; verify it from the same directory with
  **no** `-root` (or `-root .`). Passing `-root dl` would look for
  `dl/dl/app.bin` and correctly report `MISSING`.
- Manifest generated from `checksum -dir backup` contains paths relative to
  `backup` (`ledger.txt`); verify with `-root backup`.

## 1. Verify a downloaded software artifact

Create a manifest from the download, then verify it later (or on another
machine that has the manifest):

```console
$ airlock checksum dl/app.bin > dl/app.bin.sums
5ab87c44b2adfd34f31b65f5d6c4963a8c3ccc35e6fa87a080c566385e48306c  dl/app.bin
$ airlock verify -manifest dl/app.bin.sums
OK       dl/app.bin (sha256:5ab87c44b2adfd34…)
1 of 1 artifacts verified
VERIFICATION PASSED
$ echo $?
0
```

A tampered download fails loudly with exit code 1 — see example 6.

## 2. Backup integrity check

`-dir` recursively hashes a tree; `-out` writes the manifest atomically:

```console
$ airlock checksum -dir backup -out backup.sums
$ cat backup.sums
6eabf70787527d5e7d4c38ab386128cd34dbcc56a41a90df04a86bc66323c82a  ledger.txt
444e0fffbd825e9610ff5b199485707a0c895339ae80c15cc8a8aee41b106fda  notes.txt
$ airlock verify -manifest backup.sums -root backup -quiet
2 of 2 artifacts verified
VERIFICATION PASSED
$ echo $?
0
```

## 3. Compare two directory snapshots

The canonical way to answer "what changed between the two states of this
tree?" — e.g. before and after an upgrade:

```console
$ airlock checksum -dir snap1 -out snap1.sums
$ airlock checksum -dir snap2 -out snap2.sums
$ airlock compare snap1.sums snap2.sums
CHANGED  mod.txt (digest differs)
  baseline: 2d27fbdf4e8ca207afbfa388ca9172fbcc6c70e534af2476b3b704f87debadcf
  current:  81db67b6a5702b9b68f0016f061c409bf3fb16d062fc854d1b424bb4e9c28c56
ADDED    new.txt (present in current only)
REMOVED  old.txt (present in baseline only)
3 difference(s): 1 added, 1 removed, 1 changed
COMPARISON FAILED
$ echo $?
1
```

Exit `0` means the snapshots are identical. For machine consumption add
`-format json` (schema in [cli.md](cli.md#json-schema)); results are sorted
by path and byte-identical across runs.

## 4. Release artifacts

Publish a `CHECKSUMS` file alongside a release, then let consumers verify
every asset (including signatures) in one shot:

```console
$ airlock checksum rel/pkg-1.0.0.tar.gz rel/pkg-1.0.0.tar.gz.sig > rel/CHECKSUMS
$ cat rel/CHECKSUMS
aee22376d742d2c60a9fc211545ebf2139cc896882ff084c0cdc4fe23603a511  rel/pkg-1.0.0.tar.gz
0a017e570e0b4626683b04224173c91586bdcff8767c95ed58078dc0a693896c  rel/pkg-1.0.0.tar.gz.sig
$ airlock verify -manifest rel/CHECKSUMS
OK       rel/pkg-1.0.0.tar.gz (sha256:aee22376d742d2c6…)
OK       rel/pkg-1.0.0.tar.gz.sig (sha256:0a017e570e0b4626…)
2 of 2 artifacts verified
VERIFICATION PASSED
$ echo $?
0
```

Manifest lines are coreutils-`sha256sum` compatible, so
`sha256sum -c CHECKSUMS` also works for consumers who prefer it.

## 5. CI verification

In a pipeline, verify build outputs against a manifest committed to the
repository (or generated in a prior stage). Exit code alone is the gate:

```console
$ airlock checksum ci/build.out > ci/expected.sums
$ airlock verify -manifest ci/expected.sums -format json > ci/report.json
$ echo $?
0
$ grep -c '"status": "ok"' ci/report.json
1
```

Because stdout carries data only and stderr carries diagnostics, a failing
CI step shows the human-readable reasons on the console while the JSON
artifact stays parseable. No TTY, no prompts, no network: safe in any
sandboxed runner.

## 6. Accidental modification detection

The same manifest catches both tampering and accidental edits:

```console
$ printf 'TAMPERED\n' > mod/file.txt
$ airlock verify -manifest mod.sums
MISMATCH mod/file.txt
  expected: sha256:25718360e05d3c2d0963d1381e9dd4dae5fca789244ee4b9f861adcc0cc96218
  computed: sha256:314cbe4410c173d9716307a8d25f58f61f3afe467a47f0272020ff3db29a17b2
0 of 1 artifacts verified
VERIFICATION FAILED
$ echo $?
1
```

After restoring the file, verification passes again with exit `0`. Digest
comparison is constant-time, so timing side channels do not leak which
prefix of a digest matched.

## Getting help

```console
$ airlock help              # global usage, exit 0, stdout
$ airlock help verify       # per-command usage, flags, exit codes
$ airlock compare -h        # same via flag form
$ airlock version           # build-stamped version, exit 0
```

Unknown commands, unknown flags, and unknown `-format` values exit `2` with
the diagnostic on stderr and stdout left empty — scripts can treat any
non-`0`/`1` code as "the invocation itself was wrong".
