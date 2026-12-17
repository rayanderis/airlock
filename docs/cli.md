# Airlock CLI reference

`airlock` is an offline, non-interactive artifact verification tool. It never
touches the network, never executes the artifacts it inspects, never prompts
for input, and never reads stdin. All output is plain ASCII text: no ANSI
color, no cursor control, no width-dependent layout.

## Exit codes

Every command honors one stable contract. Scripts and CI pipelines may rely on
these codes; they will not change within a major version.

| Code | Meaning |
|------|---------|
| `0`  | Success. For `verify`: every listed artifact matched its manifest. For `compare`: the two manifests are identical. For `help`/`version`: informational output was produced. |
| `1`  | Data problem. At least one verification failed, the manifests differ, or an input manifest cannot be read/parsed. Never a silent pass. |
| `2`  | Usage error. Unknown command/flag/format, missing required flag, wrong number of positional arguments. Diagnostics go to stderr; stdout stays empty. |

## Stream contract

- **stdout carries data only.** Manifest lines (checksum), report output
  (verify/compare), help text (explicit `help`), and the version string.
- **stderr carries diagnostics only.** Usage errors, per-artifact failure
  notes, and parse errors. On success, stderr is empty for every command.

## Commands

### `airlock checksum` — build a manifest

Streams SHA-256 (default) or SHA-512 over each input file and prints one
`<digest>  <path>` line per file, sorted by path. Duplicate inputs are
deduplicated. Output is byte-identical across runs.

```
airlock checksum [-algo sha256|sha512] [-out <file>] [-dir <root>] [-exclude <pattern>]... [-jobs <n>] [--] <file>...
```

| Flag | Meaning |
|------|---------|
| `-algo` | `sha256` (default) or `sha512`. |
| `-out` | Write the manifest to `<file>` atomically (temp file + rename) instead of stdout. |
| `-dir` | Recursively hash every regular file under `<root>`. Required with `-exclude`. |
| `-exclude` | Repeatable. A pattern without `/` matches base names anywhere (a matching directory prunes its subtree); a pattern with `/` matches the full relative path (`path.Match`; `*` never crosses `/`). Malformed patterns fail loudly. |
| `-jobs` | Number of concurrent hashing workers (default `1` = sequential). Values > 1 use a bounded worker pool; manifest output stays byte-identical. Values < 1 are a usage error (exit 2). |

### `airlock verify` — check files against a manifest

```
airlock verify [-manifest <file>] [-root <dir>] [-format text|json] [-strict] [-quiet] [-verbose] [-jobs <n>] [--] <file>...
```

| Flag | Meaning |
|------|---------|
| `-manifest` | Required. The manifest to verify against. |
| `-root` | Base directory for resolving manifest-relative paths (default: current directory). |
| `-format` | `text` (default) or `json`. See JSON schema below. |
| `-strict` | Also report files present under the scan root but absent from the manifest as `unexpected`, and fail. Requires that scan roots are known (explicit files or `-root` semantics apply as documented in the help text). `-exclude` requires `-strict`. |
| `-quiet` | Suppress per-artifact lines; keep the summary. Mutually exclusive with `-verbose`. |
| `-verbose` | Per-artifact lines plus the summary. |
| `-jobs` | Number of concurrent verification workers (default `1` = sequential). Bounded pool; report output is unchanged. Values < 1 are a usage error (exit 2). |

Digest comparison is constant-time. The algorithm is detected per manifest
entry from digest length (64 hex = SHA-256, 128 hex = SHA-512), so mixed
manifests verify correctly.

### `airlock compare` — diff two manifests

```
airlock compare [-format text|json] <baseline> <current>
```

Deterministically compares two manifests by path: `added` (current only),
`removed` (baseline only), `changed` (digest differs; `expected` holds the
baseline digest, `computed` the current one). Exit `0` only when the manifests
are identical; exit `1` when they differ or either manifest cannot be
read/parsed.

### `airlock version` — print the version

```
airlock version
```

Always exit `0`. The string is stamped at build time via
`-ldflags "-X airlock/internal/report.Version=..."`; development builds print
`dev`.

### `airlock help [<command>]` — help

```
airlock help            # global usage: exit 0, stdout
airlock help verify     # per-command usage + examples + exit codes
airlock verify -h       # same, flag form
```

Explicit help is a success path: text goes to stdout, exit `0`. An unknown
topic (`airlock help bogus`) is a usage error: exit `2`. Invoking a command
with no arguments at all is also a usage error (exit `2`) — help is only
printed on stdout when explicitly requested.

## JSON schema

`verify -format json` and `compare -format json` emit one JSON object,
2-space indented, with a trailing newline. The schema is part of the public
contract and is pinned by contract tests:

```json
{
  "tool": "airlock",
  "version": "dev",
  "results": [
    {
      "path": "etc/passwd",
      "status": "ok",
      "algorithm": "sha256",
      "expected": "...",
      "computed": "...",
      "detail": ""
    }
  ]
}
```

- Top-level keys are exactly `tool`, `version`, `results`.
- `results` is sorted lexicographically by `path`; output is byte-identical
  across runs.
- Per-result keys: `path`, `status` (always present); `algorithm`, `expected`,
  `computed`, `detail` (present when meaningful; omitted otherwise).
- `status` enum — verify: `ok`, `mismatch`, `missing`, `unexpected`;
  compare: `added`, `removed`, `changed`.
- HTML escaping is disabled: path characters such as `<`, `>`, `&` survive
  verbatim.

## Determinism guarantees

- Manifest and report ordering is sorted by path, never filesystem order.
- Repeated runs over unchanged inputs produce byte-identical stdout.
- No timestamps, no hostnames, no random values appear in any output.
