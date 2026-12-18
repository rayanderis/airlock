package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// p5LogContentsSHA256 is sha256("log contents"), recomputed from coreutils
// on 2026-12-15 and pinned as a literal so golden tests never compare the
// code under test against itself.
const p5LogContentsSHA256 = "06e7f1f50b80ca796e1050bcd4160954ca66812012686f03e2ab118ad3729119"

// TestPhase5BadFlagsAreUsageErrors pins the exit-2 contract for unknown flags
// on every verb that parses flags: usage errors go to stderr only, stdout
// stays clean, exit code is 2.
func TestPhase5BadFlagsAreUsageErrors(t *testing.T) {
	cases := []struct{ verb string }{
		{"checksum"},
		{"verify"},
		{"compare"},
		{"version"},
	}
	for _, c := range cases {
		code, stdout, stderr := runCLI(t, c.verb, "-bogus-flag-xyz")
		if code != 2 {
			t.Errorf("%s -bogus: exit = %d, want 2 (stdout=%q stderr=%q)", c.verb, code, stdout, stderr)
		}
		if stdout != "" {
			t.Errorf("%s -bogus: stdout must be empty on usage error, got %q", c.verb, stdout)
		}
		if stderr == "" {
			t.Errorf("%s -bogus: stderr must be non-empty on usage error", c.verb)
		}
	}
}

// TestPhase5VerifyStrictBadExcludeIsUsageError pins that a malformed
// -exclude pattern under -strict fails as a usage error (exit 2), never as a
// silent pass.
func TestPhase5VerifyStrictBadExcludeIsUsageError(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("abc"))
	manifest := filepath.Join(dir, "SHA256SUMS")
	writeFile(t, manifest, []byte(abcDigest+"  a.txt\n"))
	code, stdout, stderr := runCLI(t, "verify", "-strict", "-exclude", "[", "-manifest", manifest, "-root", dir)
	if code != 2 {
		t.Errorf("bad exclude: exit = %d, want 2 (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	if stdout != "" {
		t.Errorf("bad exclude: stdout must be empty, got %q", stdout)
	}
	if stderr == "" {
		t.Error("bad exclude: stderr must be non-empty")
	}
}

// TestPhase5VerifyOutWriteFailureIsExit2 pins that a failed manifest write
// (-out pointing at a non-existent directory) exits 2 with an actionable
// stderr message — a failed write must never look like success.
func TestPhase5VerifyOutWriteFailureIsExit2(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("abc"))
	manifest := filepath.Join(dir, "SHA256SUMS")
	writeFile(t, manifest, []byte(abcDigest+"  a.txt\n"))
	badOut := filepath.Join(dir, "no-such-dir", "out.manifest")
	code, stdout, stderr := runCLI(t, "checksum", "-dir", dir, "-out", badOut)
	if code != 2 {
		t.Errorf("failed -out write: exit = %d, want 2 (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	if stdout != "" {
		t.Errorf("failed -out write: stdout must be empty, got %q", stdout)
	}
	if !strings.Contains(stderr, "airlock") {
		t.Errorf("failed -out write: stderr should name airlock, got %q", stderr)
	}
}

// TestPhase5OutOntoDirectoryFailsCleanly pins that -out pointing at an
// existing directory fails as a usage error (exit 2) without destroying the
// directory: a failed operation must never silently produce a successful one.
func TestPhase5OutOntoDirectoryFailsCleanly(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("abc"))
	outDir := filepath.Join(dir, "outdir")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(t, "checksum", "-dir", dir, "-out", outDir)
	if code != 2 {
		t.Errorf("-out onto directory: exit = %d, want 2 (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	if stdout != "" {
		t.Errorf("-out onto directory: stdout must be empty, got %q", stdout)
	}
	if stderr == "" {
		t.Error("-out onto directory: stderr must be non-empty")
	}
	if _, err := os.Stat(outDir); err != nil {
		t.Errorf("-out onto directory must not remove the target directory: %v", err)
	}
}

// TestPhase5StrictIgnoresOutsideTreeEntries pins the findUnexpected guard:
// manifest entries whose absolute path escapes the -root tree are known keys
// for verification but never counted as unexpected tree files. The whole
// command must still exit 0 when every listed file verifies.
func TestPhase5StrictIgnoresOutsideTreeEntries(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "tree")
	writeFile(t, filepath.Join(root, "a.txt"), []byte("abc"))
	outside := filepath.Join(base, "outside.txt")
	writeFile(t, outside, []byte("log contents"))

	manifest := filepath.Join(base, "SHA256SUMS")
	writeFile(t, manifest, []byte(abcDigest+"  a.txt\n"+p5LogContentsSHA256+"  "+filepath.ToSlash(outside)+"\n"))

	code, stdout, stderr := runCLI(t, "verify", "-strict", "-manifest", manifest, "-root", root)
	if code != 0 {
		t.Fatalf("outside-tree entry: exit = %d, want 0 (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	if strings.Contains(stdout, "UNEXPECTED") {
		t.Errorf("outside-tree absolute entry must not be reported UNEXPECTED:\n%s", stdout)
	}
	if !strings.Contains(stdout, "2 of 2 artifacts verified") {
		t.Errorf("expected both manifest entries verified in summary, got:\n%s", stdout)
	}
}

// TestPhase5CompareCurrentParseErrorFails pins that a malformed *current*
// manifest in compare exits 1 with an actionable stderr message naming the
// operand — a hostile manifest must never silently compare as equal.
func TestPhase5CompareCurrentParseErrorFails(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "base.manifest")
	writeFile(t, good, []byte(abcDigest+"  a.txt\n"))
	bad := filepath.Join(dir, "cur.manifest")
	writeFile(t, bad, []byte("not a manifest line at all\n"))
	code, stdout, stderr := runCLI(t, "compare", good, bad)
	if code != 1 {
		t.Errorf("malformed current manifest: exit = %d, want 1 (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	if stdout != "" {
		t.Errorf("malformed current manifest: stdout must be empty, got %q", stdout)
	}
	if !strings.Contains(stderr, "current") {
		t.Errorf("malformed current manifest: stderr should name the current operand, got %q", stderr)
	}
}

// TestPhase5CompareAlgorithmMismatchDetail pins the compare detail string for
// a path whose digest algorithm changed between baseline and current.
func TestPhase5CompareAlgorithmMismatchDetail(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	writeFile(t, filepath.Join(tree, "a.txt"), []byte("abc"))
	base := filepath.Join(dir, "base.manifest")
	cur := filepath.Join(dir, "cur.manifest")
	if code, _, stderr := runCLI(t, "checksum", "-dir", tree, "-out", base); code != 0 {
		t.Fatalf("baseline manifest: exit %d, stderr %q", code, stderr)
	}
	if code, _, stderr := runCLI(t, "checksum", "-dir", tree, "-algo", "sha512", "-out", cur); code != 0 {
		t.Fatalf("current manifest: exit %d, stderr %q", code, stderr)
	}
	code, stdout, stderr := runCLI(t, "compare", base, cur)
	if code != 1 {
		t.Fatalf("algorithm mismatch compare: exit = %d, want 1 (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	want := "digest differs (baseline algorithm sha256, current algorithm sha512)"
	if !strings.Contains(stdout, want) {
		t.Errorf("compare output missing %q:\n%s", want, stdout)
	}
}

// TestPhase5GoldenManifestFormat pins the exact bytes of a generated manifest:
// deterministic ordering, "<digest><two spaces><relative path>" per line.
func TestPhase5GoldenManifestFormat(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("abc"))
	writeFile(t, filepath.Join(dir, "b.txt"), []byte(""))
	writeFile(t, filepath.Join(dir, "sub", "c.dat"), []byte("log contents"))
	out := filepath.Join(dir, "SHA256SUMS")
	code, stdout, stderr := runCLI(t, "checksum", "-dir", dir, "-out", out)
	if code != 0 {
		t.Fatalf("checksum -dir: exit %d, stderr %q", code, stderr)
	}
	if stdout != "" {
		t.Errorf("-out mode must not also write to stdout, got %q", stdout)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want := abcDigest + "  a.txt\n" +
		emptyDigestSHA256 + "  b.txt\n" +
		p5LogContentsSHA256 + "  sub/c.dat\n"
	if string(got) != want {
		t.Errorf("manifest bytes =\n%q\nwant:\n%q", string(got), want)
	}
}

// TestPhase5GoldenTextReport pins the exact bytes of the default text
// verification report: per-line OK entries with truncated digests, then the
// summary and verdict.
func TestPhase5GoldenTextReport(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("abc"))
	writeFile(t, filepath.Join(dir, "sub", "c.dat"), []byte("log contents"))
	manifest := filepath.Join(dir, "SHA256SUMS")
	writeFile(t, manifest, []byte(abcDigest+"  a.txt\n"+p5LogContentsSHA256+"  sub/c.dat\n"))
	code, stdout, stderr := runCLI(t, "verify", "-manifest", manifest, "-root", dir)
	if code != 0 {
		t.Fatalf("verify: exit %d, stderr %q", code, stderr)
	}
	want := "OK       a.txt (sha256:ba7816bf8f01cfea…)\n" +
		"OK       sub/c.dat (sha256:06e7f1f50b80ca79…)\n" +
		"2 of 2 artifacts verified\n" +
		"VERIFICATION PASSED\n"
	if stdout != want {
		t.Errorf("text report =\n%q\nwant:\n%q", stdout, want)
	}
}

// TestPhase5GoldenCompareReport pins the exact bytes of the compare text
// report for a baseline/current pair with one removal, one addition and one
// changed digest, in deterministic path order.
func TestPhase5GoldenCompareReport(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.manifest")
	cur := filepath.Join(dir, "cur.manifest")
	writeFile(t, base, []byte(abcDigest+"  gone.txt\n"+abcDigest+"  same.txt\n"))
	writeFile(t, cur, []byte(emptyDigestSHA256+"  same.txt\n"+abcDigest+"  new.txt\n"))
	code, stdout, stderr := runCLI(t, "compare", base, cur)
	if code != 1 {
		t.Fatalf("compare: exit = %d, want 1 (stderr=%q)", code, stderr)
	}
	want := "REMOVED  gone.txt (present in baseline only)\n" +
		"ADDED    new.txt (present in current only)\n" +
		"CHANGED  same.txt (digest differs)\n" +
		"  baseline: " + abcDigest + "\n" +
		"  current:  " + emptyDigestSHA256 + "\n" +
		"3 difference(s): 1 added, 1 removed, 1 changed\n" +
		"COMPARISON FAILED\n"
	if stdout != want {
		t.Errorf("compare report =\n%q\nwant:\n%q", stdout, want)
	}
}

// TestPhase5CommandHelpTextContract pins that every documented topic renders
// help text on stdout with exit 0, and that each topic's help names itself.
func TestPhase5CommandHelpTextContract(t *testing.T) {
	topics := []string{"checksum", "verify", "compare", "version", "help"}
	for _, topic := range topics {
		code, stdout, stderr := runCLI(t, "help", topic)
		if code != 0 {
			t.Errorf("help %s: exit = %d, want 0 (stderr=%q)", topic, code, stderr)
			continue
		}
		if !strings.Contains(stdout, "Usage:") {
			t.Errorf("help %s: stdout missing Usage: header:\n%s", topic, stdout)
		}
		if !strings.Contains(stdout, "airlock") {
			t.Errorf("help %s: stdout missing airlock references:\n%s", topic, stdout)
		}
		if stderr != "" {
			t.Errorf("help %s: stderr must be empty, got %q", topic, stderr)
		}
	}
}

// TestPhase5ConcurrentRunCLI pins race-safety of the CLI dispatch layer:
// concurrent in-process invocations over a shared tree must produce identical
// results. Part of the -race gate.
func TestPhase5ConcurrentRunCLI(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("abc"))
	writeFile(t, filepath.Join(dir, "sub", "b.txt"), []byte("log contents"))
	manifest := filepath.Join(dir, "SHA256SUMS")
	if code, _, stderr := runCLI(t, "checksum", "-dir", dir, "-out", manifest); code != 0 {
		t.Fatalf("baseline manifest: exit %d, stderr %q", code, stderr)
	}

	const goroutines = 8
	codes := make([]int, goroutines)
	outs := make([]string, goroutines)
	errs := make([]string, goroutines)
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			if g%2 == 0 {
				codes[g], outs[g], errs[g] = runCLI(t, "checksum", "-dir", dir)
			} else {
				codes[g], outs[g], errs[g] = runCLI(t, "verify", "-manifest", manifest, "-root", dir)
			}
		}(g)
	}
	wg.Wait()
	for g := 0; g < goroutines; g++ {
		if codes[g] != 0 {
			t.Errorf("goroutine %d: exit = %d, want 0 (stderr=%q)", g, codes[g], errs[g])
		}
	}
	// Every checksum invocation must produce byte-identical manifests.
	for g := 2; g < goroutines; g += 2 {
		if outs[g] != outs[0] {
			t.Errorf("goroutine %d: concurrent manifest output differs from goroutine 0", g)
		}
	}
}

// TestPhase5RegressionDuplicateManifestPathsFailLoudly is a regression pin:
// a manifest listing the same path twice with conflicting digests must fail
// verification loudly (exit 1), never silently pick a winner.
func TestPhase5RegressionDuplicateManifestPathsFailLoudly(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("abc"))
	manifest := filepath.Join(dir, "SHA256SUMS")
	writeFile(t, manifest, []byte(abcDigest+"  a.txt\n"+emptyDigestSHA256+"  a.txt\n"))
	code, stdout, stderr := runCLI(t, "verify", "-manifest", manifest, "-root", dir)
	if code != 1 {
		t.Errorf("duplicate conflicting paths: exit = %d, want 1 (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "duplicate") {
		t.Errorf("duplicate conflicting paths: stderr should mention duplicate, got %q", stderr)
	}
}

// TestPhase5StrictWalkErrorIsExit1 pins that a tree walk failure under -strict
// (unreadable subdirectory) fails verification loudly with exit 1. Permission
// boundaries are not enforced for root, so this test skips when running as
// root, mirroring the phase-3 convention.
func TestPhase5StrictWalkErrorIsExit1(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX chmod permission bits")
	}
	if os.Geteuid() == 0 {
		t.Skip("permission-boundary test skipped: running as root")
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("abc"))
	if err := os.MkdirAll(filepath.Join(dir, "locked"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "locked"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "locked"), 0o755) })
	manifest := filepath.Join(dir, "SHA256SUMS")
	writeFile(t, manifest, []byte(abcDigest+"  a.txt\n"))
	code, stdout, stderr := runCLI(t, "verify", "-strict", "-manifest", manifest, "-root", dir)
	if code != 1 {
		t.Errorf("unreadable subtree: exit = %d, want 1 (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	if strings.Contains(stdout, "VERIFICATION PASSED") {
		t.Error("a failed tree walk must never print VERIFICATION PASSED")
	}
	if stderr == "" {
		t.Error("unreadable subtree: stderr must explain the failure")
	}
}
