// Command airlock is the offline software intake verification CLI.
//
// Exit codes (deterministic):
//
//	0  all requested verifications succeeded (compare: no differences)
//	1  at least one verification failed (mismatch, missing file, unexpected
//	   file in strict mode, unreadable input, bad or unreadable manifest;
//	   compare: differences found)
//	2  usage or internal error (bad flags, bad exclusion pattern,
//	   manifest or report write failure)
//
// The tool never accesses the network and never executes artifact content.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"airlock/internal/checksum"
	"airlock/internal/manifest"
	"airlock/internal/report"
	"airlock/internal/walk"
)

func main() {
	code, _ := run(os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(code)
}

func run(args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(stderr, globalUsage)
		return 2, errors.New("no command given")
	}
	switch args[0] {
	case "checksum":
		return cmdChecksum(args[1:], stdout, stderr)
	case "verify":
		return cmdVerify(args[1:], stdout, stderr)
	case "compare":
		return cmdCompare(args[1:], stdout, stderr)
	case "version":
		return cmdVersion(args[1:], stdout, stderr)
	case "help":
		return cmdHelp(args[1:], stdout, stderr)
	case "-h", "--help", "-help":
		fmt.Fprint(stdout, globalUsage)
		return 0, nil
	default:
		fmt.Fprintf(stderr, "airlock: unknown command %q; try 'airlock help'\n\n%s", args[0], globalUsage)
		return 2, fmt.Errorf("unknown command %q", args[0])
	}
}

// excludeFlag collects repeatable -exclude pattern values.
type excludeFlag []string

func (e *excludeFlag) String() string { return strings.Join(*e, ",") }

func (e *excludeFlag) Set(v string) error {
	*e = append(*e, v)
	return nil
}

func cmdChecksum(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("checksum", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {} // help text is ours: see commandHelpText
	outPath := fs.String("out", "", "write manifest to this file instead of stdout")
	algoName := fs.String("algo", "sha256", "digest algorithm: sha256 or sha512")
	dir := fs.String("dir", "", "recursively scan this directory; manifest paths are relative to it")
	var excludes excludeFlag
	fs.Var(&excludes, "exclude", "exclusion pattern (repeatable; requires -dir)")
	jobs := fs.Int("jobs", 1, "number of concurrent hashing workers (1 = sequential)")
	if halt, code := parseFlags(fs, args, "checksum", stdout, stderr); halt {
		return code, nil
	}
	algo, err := checksum.ParseAlgorithm(*algoName)
	if err != nil {
		fmt.Fprintln(stderr, "airlock checksum:", err)
		return 2, err
	}
	if *jobs < 1 {
		return usageError(stderr, "checksum", "-jobs must be at least 1")
	}

	var lines []string
	if *dir != "" {
		if len(fs.Args()) > 0 {
			return usageError(stderr, "checksum", "-dir cannot be combined with explicit file arguments")
		}
		lines, err = dirManifestLines(*dir, algo, excludes, *jobs, stderr)
		if err != nil {
			return exitCodeFor(err), err
		}
	} else {
		if len(excludes) > 0 {
			return usageError(stderr, "checksum", "-exclude requires -dir")
		}
		files := fs.Args()
		if len(files) == 0 {
			return usageError(stderr, "checksum", "no input files")
		}
		lines = make([]string, len(files))
		errs := mapFiles(len(files), *jobs, func(i int) error {
			digest, err := checksum.HashFileWith(algo, files[i])
			if err != nil {
				return err
			}
			lines[i] = digest + "  " + normalizePath(files[i])
			return nil
		})
		failed := false
		for _, err := range errs {
			if err != nil {
				fmt.Fprintln(stderr, "airlock checksum:", err)
				failed = true
			}
		}
		if failed {
			// A failed or incomplete verification must never silently succeed.
			return 1, errors.New("one or more files could not be hashed")
		}
	}

	// Decorate-sort-undecorate: pathKey once per line instead of once per
	// comparison (O(n) Cut scans instead of O(n log n)).
	keys := make([]string, len(lines))
	for i, l := range lines {
		keys[i] = pathKey(l)
	}
	sort.Slice(lines, func(i, j int) bool { return keys[i] < keys[j] })
	lines = dedupeLines(lines)
	content := ""
	if len(lines) > 0 {
		content = strings.Join(lines, "\n") + "\n"
	}

	if *outPath == "" {
		fmt.Fprint(stdout, content)
		return 0, nil
	}
	if err := writeManifestFile(*outPath, []byte(content)); err != nil {
		fmt.Fprintln(stderr, "airlock checksum: writing manifest:", err)
		return 2, err
	}
	return 0, nil
}

// dirManifestLines recursively scans dir and returns manifest lines for every
// enumerable entry. Walk/enumeration failures are data problems (exit 1: an
// incomplete manifest must not succeed); malformed exclusion patterns are
// configuration problems (exit 2).
func dirManifestLines(dir string, algo checksum.Algorithm, patterns []string, jobs int, stderr io.Writer) ([]string, error) {
	var filter *walk.Filter
	if len(patterns) > 0 {
		f, err := walk.NewFilter(patterns)
		if err != nil {
			fmt.Fprintln(stderr, "airlock checksum:", err)
			return nil, err
		}
		filter = f
	}
	paths, err := walk.Files(dir, filter)
	if err != nil {
		fmt.Fprintln(stderr, "airlock checksum:", err)
		return nil, errWalk{err}
	}
	lines := make([]string, len(paths))
	errs := mapFiles(len(paths), jobs, func(i int) error {
		digest, err := checksum.HashFileWith(algo, filepath.Join(dir, filepath.FromSlash(paths[i])))
		if err != nil {
			return err
		}
		lines[i] = digest + "  " + paths[i]
		return nil
	})
	failed := false
	for _, err := range errs {
		if err != nil {
			fmt.Fprintln(stderr, "airlock checksum:", err)
			failed = true
		}
	}
	if failed {
		return nil, errWalk{errors.New("one or more files could not be hashed")}
	}
	return lines, nil
}

// errWalk marks enumeration failures so the CLI can exit 1 (data problem),
// keeping configuration problems (bad patterns) on exit 2.
type errWalk struct{ error }

func exitCodeFor(err error) int {
	var we errWalk
	if errors.As(err, &we) {
		return 1
	}
	return 2
}

// writeManifestFile writes content to path atomically: bytes land in a
// temporary file in the destination directory and are renamed into place, so
// an interrupted or failed run can never leave a truncated manifest at the
// final path. The mode is fixed at 0644 regardless of umask, keeping the
// written artifact deterministic. The destination directory must already
// exist and be writable; failures surface as exit code 2.
func writeManifestFile(path string, content []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".airlock-manifest-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	done := false
	defer func() {
		if !done {
			os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	done = true
	return nil
}

// dedupeLines removes adjacent identical manifest lines (same path, same
// digest — e.g. the same file listed twice). Lines for one path with
// different digests are kept: the manifest parser then rejects the manifest
// explicitly instead of the CLI silently dropping evidence.
func dedupeLines(lines []string) []string {
	if len(lines) < 2 {
		return lines
	}
	out := make([]string, 1, len(lines))
	out[0] = lines[0]
	for _, l := range lines[1:] {
		if l != out[len(out)-1] {
			out = append(out, l)
		}
	}
	return out
}

func cmdVerify(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {} // help text is ours: see commandHelpText
	manifestPath := fs.String("manifest", "", "path to checksum manifest (required)")
	root := fs.String("root", ".", "base directory for manifest-relative paths")
	format := fs.String("format", "text", "report format: text or json")
	strict := fs.Bool("strict", false, "fail if any file under -root is not listed in the manifest")
	quiet := fs.Bool("quiet", false, "suppress per-result lines; summary and verdict only")
	verbose := fs.Bool("verbose", false, "print full digests instead of truncated ones")
	var excludes excludeFlag
	fs.Var(&excludes, "exclude", "exclusion pattern for the -strict tree scan (repeatable)")
	jobs := fs.Int("jobs", 1, "number of concurrent verification workers (1 = sequential)")
	if halt, code := parseFlags(fs, args, "verify", stdout, stderr); halt {
		return code, nil
	}
	if *manifestPath == "" {
		return usageError(stderr, "verify", "-manifest is required")
	}
	if *format != "text" && *format != "json" {
		return usageError(stderr, "verify", fmt.Sprintf("unknown format %q (valid: text, json)", *format))
	}
	if len(excludes) > 0 && !*strict {
		return usageError(stderr, "verify", "-exclude requires -strict")
	}
	if *quiet && *verbose {
		return usageError(stderr, "verify", "-quiet and -verbose are mutually exclusive")
	}
	if *jobs < 1 {
		return usageError(stderr, "verify", "-jobs must be at least 1")
	}

	m, err := manifest.ParseFile(*manifestPath)
	if err != nil {
		fmt.Fprintln(stderr, "airlock verify:", err)
		return 1, err
	}

	explicit := fs.Args()
	targets := map[string]bool{}
	for _, f := range explicit {
		targets[normalizePath(f)] = true
	}

	entries := m.Sorted()
	todo := entries
	if len(explicit) > 0 {
		todo = make([]manifest.Entry, 0, len(entries))
		for _, e := range entries {
			if targets[e.Path] {
				todo = append(todo, e)
			}
		}
	}
	results := make([]report.Result, len(todo))
	mapFiles(len(todo), *jobs, func(i int) error {
		results[i] = verifyEntry(*root, todo[i])
		return nil
	})

	if *strict {
		var filter *walk.Filter
		if len(excludes) > 0 {
			f, err := walk.NewFilter(excludes)
			if err != nil {
				fmt.Fprintln(stderr, "airlock verify:", err)
				return 2, err
			}
			filter = f
		}
		unexpected, err := findUnexpected(*root, m, filter)
		if err != nil {
			fmt.Fprintln(stderr, "airlock verify:", err)
			return 1, err
		}
		results = append(results, unexpected...)
	}

	ok := report.AllOK(results)
	var out = stdout
	if *format == "json" {
		err = report.JSON(out, results)
	} else {
		err = report.TextWith(out, results, report.TextOptions{Quiet: *quiet, Verbose: *verbose})
	}
	if err != nil {
		fmt.Fprintln(stderr, "airlock verify: writing report:", err)
		return 2, err
	}
	if !ok {
		return 1, errors.New("verification failed")
	}
	return 0, nil
}

// findUnexpected returns one result per file under root that is not listed in
// the manifest (strict mode). Manifest entries with absolute paths are mapped
// relative to root when possible; entries outside the tree simply do not mark
// anything as known.
func findUnexpected(root string, m *manifest.Manifest, filter *walk.Filter) ([]report.Result, error) {
	paths, err := walk.Files(root, filter)
	if err != nil {
		return nil, err
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, e := range m.Sorted() {
		key := e.Path // parser guarantees cleaned, slash-separated form
		if p := filepath.FromSlash(e.Path); filepath.IsAbs(p) {
			rel, err := filepath.Rel(absRoot, p)
			if err != nil {
				continue // not relatable (e.g. different volume): cannot map
			}
			key = filepath.ToSlash(filepath.Clean(rel))
			if key == ".." || strings.HasPrefix(key, "../") {
				continue // entry lives outside the scanned tree
			}
		}
		known[key] = true
	}
	var out []report.Result
	for _, p := range paths {
		if known[p] {
			continue
		}
		out = append(out, report.Result{
			Path:   p,
			Status: report.StatusUnexpected,
			Detail: "not listed in manifest",
		})
	}
	return out, nil
}

func verifyEntry(root string, e manifest.Entry) report.Result {
	path := filepath.FromSlash(e.Path)
	// A POSIX absolute path in a portable manifest must not silently
	// become a relative or current-drive path on Windows.
	if strings.HasPrefix(e.Path, "/") && !filepath.IsAbs(path) {
		return report.Result{
			Path: e.Path, Status: report.StatusMissing,
			Algorithm: e.Algorithm.String(), Expected: e.Digest,
			Detail: "absolute manifest path is not supported on this host",
		}
	}
	if !filepath.IsAbs(path) && root != "." && root != "" {
		path = filepath.Join(root, path)
	}
	computed, err := checksum.HashFileWith(e.Algorithm, path)
	if err != nil {
		return report.Result{
			Path:      e.Path,
			Status:    report.StatusMissing,
			Algorithm: e.Algorithm.String(),
			Expected:  e.Digest,
			Detail:    err.Error(),
		}
	}
	if verr := checksum.VerifyDigest(e.Path, e.Digest, computed); verr != nil {
		return report.Result{
			Path:      e.Path,
			Status:    report.StatusMismatch,
			Algorithm: e.Algorithm.String(),
			Expected:  e.Digest,
			Computed:  computed,
			Detail:    verr.Error(),
		}
	}
	return report.Result{
		Path:      e.Path,
		Status:    report.StatusOK,
		Algorithm: e.Algorithm.String(),
		Expected:  e.Digest,
		Computed:  computed,
	}
}

// normalizePath converts OS-native separators to the slash form used inside
// manifests, keeping output deterministic across platforms.
func normalizePath(p string) string {
	return filepath.ToSlash(filepath.Clean(p))
}

// pathKey returns the path portion of a "digest  path" manifest line so that
// manifest output can be sorted deterministically by path rather than digest.
func pathKey(line string) string {
	_, p, _ := strings.Cut(line, "  ")
	return p
}

// parseFlags is the shared flag-parsing front door for every command. It maps
// flag package failures onto the stable exit-code contract: -h, -help or --help
// prints the command help text on stdout with exit code 0; any other parse
// failure prints the help text on stderr with exit code 2. halt reports whether
// the command must stop; code is the exit code to return.
func parseFlags(fs *flag.FlagSet, args []string, name string, stdout, stderr io.Writer) (halt bool, code int) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, commandHelpText(name))
			return true, 0
		}
		fmt.Fprint(stderr, commandHelpText(name))
		return true, 2
	}
	return false, 0
}

// usageError reports a usage failure on stderr: one diagnostic line followed by
// the command help text. It returns the exit-2 contract values so command
// implementations can return them directly.
func usageError(stderr io.Writer, name, msg string) (int, error) {
	fmt.Fprintf(stderr, "airlock %s: %s\n%s", name, msg, commandHelpText(name))
	return 2, errors.New(msg)
}
