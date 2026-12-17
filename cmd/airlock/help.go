package main

// Help text and command-specific usage (Phase 4: CLI and output contracts).
//
// Output contract for help:
//   - Explicit help requests (help, help <cmd>, <cmd> -h) print to stdout
//     with exit 0 and leave stderr empty.
//   - Usage errors print diagnostics to stderr with exit 2; stdout stays
//     empty for data commands.
//   - All help output is plain ASCII text: no ANSI color, no cursor
//     control, no width-dependent layout. The CLI never prompts and never
//     reads stdin, so it is safe for noninteractive and CI use.

const globalUsage = `airlock - offline software intake verification

Airlock verifies software intake offline: it never accesses the network and
never executes artifact content. Treat all inputs (manifests, archives,
metadata) as potentially hostile.

Usage:
  airlock <command> [flags] [arguments]
  airlock help <command>

Commands:
  checksum    compute SHA-256/SHA-512 digests and write a deterministic
              coreutils-compatible manifest (stdout or -out)
  verify      verify files against a manifest; -strict also fails on files
              present under -root but not listed in the manifest
  compare     compare two manifests (e.g. two directory snapshots) and
              report added/removed/changed entries
  version     print version information
  help        show this help, or command-specific help:
              airlock help <command>

Exit codes (stable contract):
  0  all requested verifications succeeded (compare: snapshots identical)
  1  at least one verification failed (mismatch, missing file, unexpected
     file in strict mode, unreadable input, bad or unreadable manifest;
     compare: differences found)
  2  usage or internal error (bad flags, bad exclusion pattern, manifest or
     report write failure)

Output contract:
  stdout carries data only (manifests, reports); stderr carries diagnostics
  only. Output is deterministic and color-free. JSON reports use a stable
  schema documented in docs/cli.md.

Quick start:
  airlock checksum -out SHA256SUMS app.bin        # create a manifest
  airlock verify -manifest SHA256SUMS -root .     # verify against it
  airlock checksum -dir release/ -out sums.txt     # directory snapshot
  airlock compare before.sums after.sums           # snapshot difference

Run 'airlock help <command>' for flags, exit codes and examples.
`

const checksumUsage = `airlock checksum - compute digests and write a deterministic manifest

Usage:
  airlock checksum [flags] <file>...
  airlock checksum -dir <directory> [flags]

Manifest line format (coreutils sha256sum/sha512sum compatible):
  <digest>  <path>
Entries are sorted by path and deduplicated, so repeated runs on identical
input produce byte-identical output. A manifest is written only when every
requested file hashed successfully; incomplete input never yields a partial
manifest.

Flags:
  -out <file>      write the manifest to this file instead of stdout.
                    Written atomically (temp file + rename, mode 0644);
                    the destination directory must exist and be writable.
  -algo <name>     digest algorithm: sha256 (default) or sha512.
  -dir <directory> recursively scan this directory instead of taking
                    explicit file arguments. Manifest paths are relative to
                    it, slash-separated and sorted. Mutually exclusive with
                    explicit file arguments.
  -exclude <pat>   exclusion pattern, repeatable; requires -dir. A pattern
                    without "/" matches base names anywhere in the tree (a
                    matching directory prunes its subtree); a pattern with
                    "/" matches the full relative path (path.Match
                    semantics: "*" never crosses "/"). Empty or malformed
                    patterns are rejected (exit 2).
  -jobs <n>        number of concurrent hashing workers (default 1 =
                    sequential). Values above 1 use bounded CPU parallelism;
                    output ordering is unaffected (manifests stay sorted).

Exit codes:
  0  every requested file was hashed and the manifest is complete
  1  at least one file could not be hashed or enumerated
  2  usage error (bad flags, bad algorithm, bad exclusion pattern,
     -out write failure)

Examples:
  # Single-file digest, printed to stdout
  airlock checksum app.bin

  # Deterministic sorted manifest for several files
  airlock checksum -out SHA256SUMS app.bin docs/readme.txt

  # SHA-512 digests
  airlock checksum -algo sha512 app.bin

  # Recursive directory snapshot with exclusions
  airlock checksum -dir release/ -exclude '*.sig' -exclude 'tmp/*' -out SHA256SUMS
`

const verifyUsage = `airlock verify - verify files against a manifest

Usage:
  airlock verify -manifest <file> [flags] [<file>...]

With no positional files, every path listed in the manifest is verified
relative to -root. Positional files select a subset of manifest entries.
The algorithm is detected per entry from the digest length (64 hex chars =
sha256, 128 = sha512), so a manifest may mix algorithms.

The report is data: it is written to stdout even when verification fails;
the exit code carries the verdict. Diagnostics go to stderr.

Flags:
  -manifest <file>  path to the checksum manifest (required).
  -root <dir>       base directory for manifest-relative paths (default ".").
  -format <fmt>     report format: text (default) or json. The JSON schema
                    is stable and documented in docs/cli.md.
  -strict            every file under -root must be listed in the manifest;
                    unlisted files are reported as UNEXPECTED and fail
                    verification. An incomplete manifest never passes
                    silently.
  -exclude <pat>     exclusion pattern for the -strict tree scan (repeatable;
                    requires -strict). See 'airlock help checksum' for
                    pattern semantics.
  -jobs <n>          number of concurrent verification workers (default 1 =
                    sequential). Values above 1 use bounded CPU parallelism;
                    the report is unaffected (results stay sorted).
  -quiet            suppress per-result lines; print summary and verdict only.
  -verbose          print full digests instead of truncated ones.
                    (-quiet and -verbose are mutually exclusive.)

Exit codes:
  0  every requested verification succeeded
  1  at least one verification failed (mismatch, missing, unexpected in
     strict mode, unreadable input, bad or unreadable manifest)
  2  usage or internal error (bad flags, bad exclusion pattern, report
     write failure)

Examples:
  # Verify every file listed in a manifest
  airlock verify -manifest SHA256SUMS -root .

  # Verify one downloaded file against a published manifest
  airlock verify -manifest SHA256SUMS -root . app.bin

  # Strict mode: also fail on unlisted files under -root
  airlock verify -manifest SHA256SUMS -root release/ -strict -exclude '*.tmp'

  # Machine-readable report for CI pipelines
  airlock verify -manifest SHA256SUMS -root . -format json -quiet
`

const compareUsage = `airlock compare - compare two manifests and report differences

Usage:
  airlock compare [-format text|json] <baseline> <current>

Compares two manifests, typically produced by 'airlock checksum -dir' on
two directory snapshots. Both manifests must parse cleanly; a malformed or
unreadable manifest is a data problem (exit 1), never a silent pass.

Differences are reported per path, sorted by path:
  REMOVED  present in the baseline manifest only
  ADDED    present in the current manifest only
  CHANGED  present in both with different digests

Flags:
  -format <fmt>  report format: text (default) or json. The JSON schema is
                 stable and documented in docs/cli.md.

Exit codes:
  0  snapshots identical (no differences)
  1  differences found, or a manifest could not be read/parsed
  2  usage error (wrong argument count, bad flags)

Examples:
  # Compare two directory snapshots
  airlock checksum -dir before/ -out before.sums
  airlock checksum -dir after/  -out after.sums
  airlock compare before.sums after.sums

  # Machine-readable difference report for CI
  airlock compare -format json before.sums after.sums
`

const versionUsage = `airlock version - print version information

Usage:
  airlock version

Prints "airlock <version>" to stdout. The version is stamped at build time
via -ldflags; development builds report "dev".

Exit codes:
  0  always (informational command)

Examples:
  airlock version
  airlock version | head -1
`

const helpUsage = `airlock help - show help

Usage:
  airlock help                 global usage
  airlock help <command>       command-specific usage, flags, exit codes,
                               and practical examples

Commands with dedicated help: checksum, verify, compare, version, help.
Every command also accepts -h, -help or --help as a flag.

Exit codes:
  0  help shown on stdout
  2  unknown help topic

Examples:
  airlock help verify
  airlock checksum -h
`

// commandHelpText returns the help text for a command name. It is the single
// source of truth for both 'airlock help <cmd>' and '<cmd> -h'.
func commandHelpText(name string) string {
	switch name {
	case "checksum":
		return checksumUsage
	case "verify":
		return verifyUsage
	case "compare":
		return compareUsage
	case "version":
		return versionUsage
	case "help":
		return helpUsage
	default:
		return globalUsage
	}
}
