package main

// Phase 4 contract tests: CLI and output contracts. These pin the stable
// surface that scripts and CI pipelines depend on:
//   - help: exit 0 on stdout, per-command help, stderr empty
//   - stdout carries data only; stderr carries diagnostics only
//   - stable JSON schema (top-level keys, per-result keys, status enums,
//     path ordering, determinism, no HTML escaping)
//   - documented exit codes (0 success / 1 data problem / 2 usage)
//   - color-independent output (no ANSI escape sequences anywhere)
//   - noninteractive operation (real built binary, stdin closed, timeout)

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// --- help contract -----------------------------------------------------

func TestHelpGlobal(t *testing.T) {
	code, stdout, stderr := runCLI(t, "help")
	if code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	if stderr != "" {
		t.Errorf("explicit help wrote to stderr: %q", stderr)
	}
	for _, want := range []string{"Usage:", "checksum", "verify", "compare", "version", "help", "Exit codes"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("global help missing %q", want)
		}
	}
}

func TestHelpCommandSpecific(t *testing.T) {
	for _, cmd := range []string{"checksum", "verify", "compare", "version", "help"} {
		code, stdout, stderr := runCLI(t, "help", cmd)
		if code != 0 {
			t.Fatalf("help %s: exit %d, want 0", cmd, code)
		}
		if stderr != "" {
			t.Errorf("help %s: wrote to stderr: %q", cmd, stderr)
		}
		if !strings.Contains(stdout, "Usage:") {
			t.Errorf("help %s: missing Usage section", cmd)
		}
		if !strings.Contains(stdout, "Exit codes") {
			t.Errorf("help %s: missing exit-code contract", cmd)
		}
		if !strings.Contains(stdout, "Examples:") && cmd != "version" {
			t.Errorf("help %s: missing usage examples", cmd)
		}
	}
}

func TestHelpUnknownTopic(t *testing.T) {
	code, stdout, stderr := runCLI(t, "help", "bogus")
	if code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if stdout != "" {
		t.Errorf("usage error wrote stdout: %q", stdout)
	}
	if !strings.Contains(stderr, "unknown command") {
		t.Errorf("stderr missing actionable message: %q", stderr)
	}
}

func TestHelpTooManyTopics(t *testing.T) {
	code, stdout, stderr := runCLI(t, "help", "verify", "compare")
	if code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if stdout != "" {
		t.Errorf("usage error wrote stdout: %q", stdout)
	}
	if stderr == "" {
		t.Errorf("usage error wrote no stderr")
	}
}

// TestHelpFlagAliases pins that -h, -help and --help on every flag-taking
// command are explicit help requests: exit 0, text on stdout, stderr empty.
func TestHelpFlagAliases(t *testing.T) {
	for _, cmd := range []string{"checksum", "verify", "compare", "version"} {
		for _, h := range []string{"-h", "-help", "--help"} {
			code, stdout, stderr := runCLI(t, cmd, h)
			if code != 0 {
				t.Errorf("%s %s: exit %d, want 0", cmd, h, code)
				continue
			}
			if stderr != "" {
				t.Errorf("%s %s: stderr not empty: %q", cmd, h, stderr)
			}
			if !strings.Contains(stdout, "Usage:") {
				t.Errorf("%s %s: no usage on stdout", cmd, h)
			}
		}
	}
	// Global aliases still work.
	for _, h := range []string{"-h", "--help", "-help"} {
		code, stdout, stderr := runCLI(t, h)
		if code != 0 || stderr != "" || !strings.Contains(stdout, "Usage:") {
			t.Errorf("%s: exit %d stderr %q stdout-empty=%v", h, code, stderr, stdout == "")
		}
	}
}

// --- stdout/stderr separation -------------------------------------------

// TestUsageErrorsGoToStderrOnly pins that every usage error exits 2, writes
// nothing to stdout and prints diagnostics to stderr.
func TestUsageErrorsGoToStderrOnly(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	cases := [][]string{
		{},             // no args
		{"frobnicate"}, // unknown command
		{"verify"},     // missing -manifest
		{"verify", "-manifest", missing, "-format", "xml"}, // unknown format (checked before parse)
		{"verify", "-manifest", missing, "-quiet", "-verbose"},
		{"checksum"},                            // no input files
		{"checksum", "-exclude", "*.x"},         // exclude without dir
		{"checksum", "-algo", "bogus", "x"},     // bad algorithm
		{"compare"},                             // zero manifests
		{"compare", missing},                    // one manifest
		{"compare", missing, missing, missing},  // three manifests
		{"compare", "-format", "xml", "a", "b"}, // unknown format
		{"help", "bogus"},
		{"help", "verify", "compare"},
	}
	for _, args := range cases {
		code, stdout, stderr := runCLI(t, args...)
		if code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
		if stdout != "" {
			t.Errorf("%v: usage error wrote stdout: %q", args, stdout)
		}
		if stderr == "" {
			t.Errorf("%v: usage error wrote no stderr", args)
		}
	}
}

// TestSuccessPathsKeepStderrEmpty pins the data contract: on success, stdout
// carries the data and stderr stays empty for every command.
func TestSuccessPathsKeepStderrEmpty(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "abc.txt")
	writeFile(t, f, []byte("abc"))

	code, stdout, stderr := runCLI(t, "checksum", f)
	if code != 0 || stderr != "" {
		t.Fatalf("checksum: exit %d stderr %q", code, stderr)
	}
	// Explicit files are recorded under their normalized full path.
	if !strings.Contains(stdout, abcDigest+"  "+filepath.ToSlash(f)) {
		t.Errorf("checksum stdout missing manifest line: %q", stdout)
	}

	man := filepath.Join(dir, "M")
	writeFile(t, man, []byte(abcDigest+"  abc.txt\n"))

	code, stdout, stderr = runCLI(t, "verify", "-manifest", man, "-root", dir)
	if code != 0 || stderr != "" {
		t.Fatalf("verify: exit %d stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, "VERIFICATION PASSED") {
		t.Errorf("verify stdout missing verdict: %q", stdout)
	}

	code, stdout, stderr = runCLI(t, "compare", man, man)
	if code != 0 || stderr != "" {
		t.Fatalf("compare: exit %d stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, "COMPARISON PASSED") {
		t.Errorf("compare stdout missing verdict: %q", stdout)
	}

	code, stdout, stderr = runCLI(t, "version")
	if code != 0 || stderr != "" {
		t.Fatalf("version: exit %d stderr %q", code, stderr)
	}
	if !strings.HasPrefix(stdout, "airlock ") {
		t.Errorf("version stdout: %q", stdout)
	}
}

// --- compare contract ---------------------------------------------------

// p4Manifests builds two snapshot trees (before/after) and returns their
// manifest paths. before has keep+gone+mod(v1); after has keep+new+mod(v2).
func p4Manifests(t *testing.T) (base, cur string) {
	t.Helper()
	dir := t.TempDir()
	for _, snap := range []string{"before", "after"} {
		root := filepath.Join(dir, snap)
		writeFile(t, filepath.Join(root, "keep.txt"), []byte("same\n"))
	}
	writeFile(t, filepath.Join(dir, "before", "gone.txt"), []byte("old\n"))
	writeFile(t, filepath.Join(dir, "before", "mod.txt"), []byte("v1\n"))
	writeFile(t, filepath.Join(dir, "after", "new.txt"), []byte("new\n"))
	writeFile(t, filepath.Join(dir, "after", "mod.txt"), []byte("v2\n"))

	base = filepath.Join(dir, "before.sums")
	cur = filepath.Join(dir, "after.sums")
	for outName, root := range map[string]string{"before.sums": filepath.Join(dir, "before"), "after.sums": filepath.Join(dir, "after")} {
		out := filepath.Join(dir, outName)
		code, _, stderr := runCLI(t, "checksum", "-dir", root, "-out", out)
		if code != 0 {
			t.Fatalf("checksum %s: exit %d stderr %q", out, code, stderr)
		}
	}
	return base, cur
}

func TestCompareExitCodes(t *testing.T) {
	base, cur := p4Manifests(t)

	// identical manifests: exit 0
	code, stdout, stderr := runCLI(t, "compare", cur, cur)
	if code != 0 || stderr != "" || !strings.Contains(stdout, "COMPARISON PASSED") {
		t.Errorf("compare identical: exit %d stderr %q stdout %q", code, stderr, stdout)
	}

	// differing manifests: exit 1
	code, stdout, stderr = runCLI(t, "compare", base, cur)
	if code != 1 {
		t.Errorf("compare differing: exit %d, want 1", code)
	}
	if stderr != "" {
		t.Errorf("compare differing: diagnostics on stderr: %q", stderr)
	}
	for _, want := range []string{"REMOVED", "gone.txt", "ADDED", "new.txt", "CHANGED", "mod.txt", "COMPARISON FAILED"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("compare text report missing %q", want)
		}
	}
	if !strings.Contains(stdout, "3 difference(s): 1 added, 1 removed, 1 changed") {
		t.Errorf("compare summary line wrong: %q", stdout)
	}

	// malformed manifest: data problem, exit 1 (never a silent pass)
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.sums")
	writeFile(t, bad, []byte("not-a-digest  a.txt\n"))
	code, _, _ = runCLI(t, "compare", bad, cur)
	if code != 1 {
		t.Errorf("compare malformed baseline: exit %d, want 1", code)
	}
	code, _, _ = runCLI(t, "compare", base, bad)
	if code != 1 {
		t.Errorf("compare malformed current: exit %d, want 1", code)
	}

	// missing manifest: data problem, exit 1
	code, _, _ = runCLI(t, "compare", filepath.Join(dir, "nope.sums"), cur)
	if code != 1 {
		t.Errorf("compare missing baseline: exit %d, want 1", code)
	}
}

func TestCompareEmptyManifests(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.sums")
	writeFile(t, empty, nil)

	// An empty manifest file is a data problem, never a silent pass: the
	// parser rejects it ("no entries") and compare exits 1 for either side.
	code, stdout, stderr := runCLI(t, "compare", empty, empty)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "no entries") {
		t.Errorf("compare empty/empty: exit %d stdout %q stderr %q", code, stdout, stderr)
	}

	// empty baseline vs populated current: data problem, exit 1
	populated := filepath.Join(dir, "pop.sums")
	writeFile(t, populated, []byte(abcDigest+"  a.txt\n"))
	code, stdout, _ = runCLI(t, "compare", empty, populated)
	if code != 1 || stdout != "" {
		t.Errorf("compare empty/populated: exit %d stdout %q", code, stdout)
	}
}

func TestCompareDeterministic(t *testing.T) {
	base, cur := p4Manifests(t)
	_, text1, _ := runCLI(t, "compare", base, cur)
	_ = text1
	_, json1, _ := runCLI(t, "compare", "-format", "json", base, cur)
	for i := 0; i < 3; i++ {
		_, text2, _ := runCLI(t, "compare", base, cur)
		_, json2, _ := runCLI(t, "compare", "-format", "json", base, cur)
		if text1 != text2 || json1 != json2 {
			t.Fatal("compare output not deterministic across runs")
		}
	}
}

// --- stable JSON schema -------------------------------------------------

// sortedKeys returns the sorted key set of a JSON object.
func sortedKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// reuse report.Sort ordering semantics: plain lexicographic
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

func decodeTop(t *testing.T, stdout string) map[string]json.RawMessage {
	t.Helper()
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &top); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\n%s", err, stdout)
	}
	return top
}

func decodeResults(t *testing.T, top map[string]json.RawMessage) []map[string]json.RawMessage {
	t.Helper()
	var results []map[string]json.RawMessage
	if err := json.Unmarshal(top["results"], &results); err != nil {
		t.Fatalf("results not decodable: %v", err)
	}
	return results
}

// TestVerifyJSONSchema pins the verify JSON contract: exact top-level keys,
// per-result key subset, status enum, lexicographic path ordering, trailing
// newline, byte-identical repeats, and no HTML escaping of path characters.
func TestVerifyJSONSchema(t *testing.T) {
	dir := t.TempDir()
	// A path with characters an HTML-escaping encoder would mangle.
	writeFile(t, filepath.Join(dir, "a<b>.txt"), []byte("abc"))
	writeFile(t, filepath.Join(dir, "z.txt"), nil) // empty file matches emptyDigestSHA256
	man := filepath.Join(dir, "M")
	writeFile(t, man, []byte(abcDigest+"  a<b>.txt\n"+emptyDigestSHA256+"  z.txt\n"))

	code, stdout, stderr := runCLI(t, "verify", "-manifest", man, "-root", dir, "-format", "json")
	if code != 0 {
		t.Fatalf("verify json: exit %d stderr %q", code, stderr)
	}
	if !strings.HasSuffix(stdout, "\n") {
		t.Errorf("JSON output missing trailing newline")
	}
	top := decodeTop(t, stdout)
	if keys := sortedKeys(top); !reflect.DeepEqual(keys, []string{"results", "tool", "version"}) {
		t.Errorf("top-level keys = %v, want [results tool version]", keys)
	}
	results := decodeResults(t, top)
	if len(results) != 2 {
		t.Fatalf("results length = %d, want 2", len(results))
	}
	allowed := map[string]bool{"path": true, "status": true, "algorithm": true, "expected": true, "computed": true, "detail": true}
	required := []string{"path", "status"}
	prev := ""
	for _, r := range results {
		keys := sortedKeys(r)
		for _, k := range keys {
			if !allowed[k] {
				t.Errorf("unexpected result key %q", k)
			}
		}
		for _, k := range required {
			if _, ok := r[k]; !ok {
				t.Errorf("result missing required key %q", k)
			}
		}
		var status string
		if err := json.Unmarshal(r["status"], &status); err != nil {
			t.Fatalf("status not a string: %v", err)
		}
		switch status {
		case "ok", "mismatch", "missing", "unexpected":
		default:
			t.Errorf("status %q outside documented enum", status)
		}
		var path string
		_ = json.Unmarshal(r["path"], &path)
		if path < prev {
			t.Errorf("results not sorted by path: %q after %q", path, prev)
		}
		prev = path
	}
	// No HTML escaping: the raw path bytes must survive verbatim.
	if !strings.Contains(stdout, "a<b>.txt") {
		t.Errorf("path characters were HTML-escaped or lost: %s", stdout)
	}
	// Determinism: repeated runs are byte-identical.
	for i := 0; i < 2; i++ {
		_, again, _ := runCLI(t, "verify", "-manifest", man, "-root", dir, "-format", "json")
		if again != stdout {
			t.Fatal("JSON output not byte-identical across runs")
		}
	}
}

// TestCompareJSONSchema pins the compare JSON contract: same envelope as
// verify, statuses restricted to the compare enum.
func TestCompareJSONSchema(t *testing.T) {
	base, cur := p4Manifests(t)
	code, stdout, stderr := runCLI(t, "compare", "-format", "json", base, cur)
	if code != 1 {
		t.Fatalf("exit %d, want 1; stderr %q", code, stderr)
	}
	top := decodeTop(t, stdout)
	if keys := sortedKeys(top); !reflect.DeepEqual(keys, []string{"results", "tool", "version"}) {
		t.Errorf("top-level keys = %v, want [results tool version]", keys)
	}
	results := decodeResults(t, top)
	if len(results) != 3 {
		t.Fatalf("results length = %d, want 3", len(results))
	}
	seen := map[string]bool{}
	prev := ""
	for _, r := range results {
		var status, path string
		_ = json.Unmarshal(r["status"], &status)
		_ = json.Unmarshal(r["path"], &path)
		switch status {
		case "added", "removed", "changed":
		default:
			t.Errorf("compare status %q outside documented enum", status)
		}
		seen[status] = true
		if path < prev {
			t.Errorf("results not sorted by path: %q after %q", path, prev)
		}
		prev = path
	}
	if !seen["added"] || !seen["removed"] || !seen["changed"] {
		t.Errorf("expected all three compare statuses, got %v", seen)
	}
}

// --- color independence --------------------------------------------------

func TestNoANSIEscapeSequences(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "abc.txt"), []byte("abc"))
	man := filepath.Join(dir, "M")
	writeFile(t, man, []byte(abcDigest+"  abc.txt\n"))

	outputs := [][]string{}
	collect := func(args ...string) {
		_, stdout, stderr := runCLI(t, args...)
		outputs = append(outputs, []string{stdout, stderr})
	}
	collect("help")
	collect("help", "checksum")
	collect("help", "verify")
	collect("help", "compare")
	collect("checksum", man)
	collect("verify", "-manifest", man, "-root", dir)
	collect("verify", "-manifest", man, "-root", dir, "-format", "json")
	collect("compare", man, man)
	collect("compare", "-format", "json", man, man)
	collect("version")
	collect("frobnicate")
	collect("verify")

	for i, pair := range outputs {
		for j, out := range pair {
			if strings.Contains(out, "\x1b") {
				t.Errorf("output %d stream %d contains ANSI escape: %q", i, j, out)
			}
		}
	}
}

// --- noninteractive end-to-end (real built binary) --------------------------

// buildCLI compiles the real binary for end-to-end tests.
func buildCLI(t *testing.T) string {
	t.Helper()
	name := "airlock"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("go build unavailable in test environment: %v\n%s", err, out)
	}
	return bin
}

// TestNonInteractiveBuiltBinary drives the real binary with stdin closed and
// a hard timeout: the tool must never prompt, never block, and honor the
// documented exit codes.
func TestNonInteractiveBuiltBinary(t *testing.T) {
	bin := buildCLI(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "abc.txt"), []byte("abc"))
	man := filepath.Join(dir, "M")
	writeFile(t, man, []byte(abcDigest+"  abc.txt\n"))
	tampered := filepath.Join(dir, "tampered.txt")
	writeFile(t, tampered, []byte("abcd"))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	run := func(wantCode int, args ...string) string {
		t.Helper()
		c := exec.CommandContext(ctx, bin, args...)
		c.Stdin = nil // stdin closed: any prompting would fail or hang
		var stdout, stderr strings.Builder
		c.Stdout = &stdout
		c.Stderr = &stderr
		code := 0
		if err := c.Run(); err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("%v: %v", args, err)
			}
		}
		if code != wantCode {
			t.Fatalf("%v: exit %d, want %d (stderr: %s)", args, code, wantCode, stderr.String())
		}
		return stdout.String()
	}

	run(0, "checksum", filepath.Join(dir, "abc.txt"))
	out := run(0, "verify", "-manifest", man, "-root", dir)
	if !strings.Contains(out, "VERIFICATION PASSED") {
		t.Errorf("verify verdict missing: %q", out)
	}
	run(1, "verify", "-manifest", man, "-root", dir, "tampered.txt")
	run(0, "compare", man, man)
	run(1, "compare", man, filepath.Join(dir, "nope.sums"))
	run(2, "verify")
	run(2, "frobnicate")
	run(0, "help")
	run(0, "help", "compare")
	run(0, "version")
	if out := run(0, "checksum", "-h"); !strings.Contains(out, "Usage:") {
		t.Errorf("checksum -h missing usage: %q", out)
	}
}
