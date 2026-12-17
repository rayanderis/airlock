package main

// compare command, diff engine, version and help dispatch (Phase 4: CLI and
// output contracts). Exit codes follow the stable contract documented in the
// package comment and docs/cli.md: 0 success / 1 data problem / 2 usage.

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"airlock/internal/manifest"
	"airlock/internal/report"
)

// cmdCompare implements 'airlock compare [-format text|json] <baseline> <current>'.
// Exit 0 when the two manifests describe identical path/digest sets, 1 when
// differences are found or a manifest cannot be read/parsed, 2 on usage error.
func cmdCompare(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {} // help text is ours: see commandHelpText
	format := fs.String("format", "text", "report format: text or json")
	if halt, code := parseFlags(fs, args, "compare", stdout, stderr); halt {
		return code, nil
	}
	if *format != "text" && *format != "json" {
		return usageError(stderr, "compare", fmt.Sprintf("unknown format %q (valid: text, json)", *format))
	}
	files := fs.Args()
	if len(files) != 2 {
		return usageError(stderr, "compare", "requires exactly two manifests: <baseline> <current>")
	}

	baseline, err := manifest.ParseFile(files[0])
	if err != nil {
		fmt.Fprintln(stderr, "airlock compare: baseline:", err)
		return 1, err
	}
	current, err := manifest.ParseFile(files[1])
	if err != nil {
		fmt.Fprintln(stderr, "airlock compare: current:", err)
		return 1, err
	}

	diffs := diffManifests(baseline, current)
	if *format == "json" {
		err = report.JSON(stdout, diffs)
	} else {
		err = report.TextCompare(stdout, diffs)
	}
	if err != nil {
		fmt.Fprintln(stderr, "airlock compare: writing report:", err)
		return 2, err
	}
	if len(diffs) > 0 {
		return 1, errors.New("manifests differ")
	}
	return 0, nil
}

// diffManifests compares the baseline against the current manifest and returns
// one result per differing path, sorted deterministically by path. For CHANGED
// entries Expected holds the baseline digest and Computed the current digest.
// Duplicate paths within one manifest cannot occur (the parser rejects a
// manifest containing duplicates outright, so map lookup is unambiguous.
func diffManifests(baseline, current *manifest.Manifest) []report.Result {
	base := baseline.Sorted()
	cur := current.Sorted()

	baseIdx := make(map[string]manifest.Entry, len(base))
	for _, e := range base {
		baseIdx[e.Path] = e
	}
	curIdx := make(map[string]manifest.Entry, len(cur))
	for _, e := range cur {
		curIdx[e.Path] = e
	}

	diffs := make([]report.Result, 0, len(base)+len(cur))
	for _, e := range base {
		c, ok := curIdx[e.Path]
		switch {
		case !ok:
			diffs = append(diffs, report.Result{
				Path:      e.Path,
				Status:    report.StatusRemoved,
				Algorithm: e.Algorithm.String(),
				Expected:  e.Digest,
				Detail:    "present in baseline only",
			})
		case c.Digest != e.Digest:
			detail := "digest differs"
			if c.Algorithm.String() != e.Algorithm.String() {
				detail = fmt.Sprintf("digest differs (baseline algorithm %s, current algorithm %s)", e.Algorithm, c.Algorithm)
			}
			diffs = append(diffs, report.Result{
				Path:      e.Path,
				Status:    report.StatusChanged,
				Algorithm: c.Algorithm.String(),
				Expected:  e.Digest,
				Computed:  c.Digest,
				Detail:    detail,
			})
		}
	}
	for _, e := range cur {
		if _, ok := baseIdx[e.Path]; !ok {
			diffs = append(diffs, report.Result{
				Path:      e.Path,
				Status:    report.StatusAdded,
				Algorithm: e.Algorithm.String(),
				Computed:  e.Digest,
				Detail:    "present in current only",
			})
		}
	}
	report.Sort(diffs)
	return diffs
}

// cmdVersion implements 'airlock version'. Informational: always exit 0.
func cmdVersion(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {} // help text is ours: see commandHelpText
	if halt, code := parseFlags(fs, args, "version", stdout, stderr); halt {
		return code, nil
	}
	fmt.Fprintf(stdout, "airlock %s\n", report.Version)
	return 0, nil
}

// cmdHelp implements 'airlock help [<command>]'. Explicit help is a success
// path: text goes to stdout, exit 0. An unknown topic is a usage error: exit 2.
func cmdHelp(args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(stdout, globalUsage)
		return 0, nil
	}
	if len(args) > 1 {
		fmt.Fprintf(stderr, "airlock help: too many topics: %v\n\n%s", args, globalUsage)
		return 2, fmt.Errorf("help accepts at most one topic, got %d", len(args))
	}
	switch args[0] {
	case "checksum", "verify", "compare", "version", "help":
		fmt.Fprint(stdout, commandHelpText(args[0]))
		return 0, nil
	default:
		fmt.Fprintf(stderr, "airlock: unknown command %q; try 'airlock help'\n\n%s", args[0], globalUsage)
		return 2, fmt.Errorf("unknown command %q", args[0])
	}
}
