package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestVerifyExplicitTargetsMatchingNoEntriesFails pins the fail-loud contract
// (Phase 12 Review Two, finding F-12-07): positional targets that match no
// manifest entry verify nothing, and an empty result set must never be
// reported as a successful assessment (report.AllOK returns false for zero
// results). Exit code 1 carries the verdict.
func TestVerifyExplicitTargetsMatchingNoEntriesFails(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("a"))
	manifestPath := filepath.Join(dir, "SHA256SUMS")
	writeFile(t, manifestPath, []byte(abcDigest+"  a.txt\n"))

	code, stdout, _ := runCLI(t, "verify", "-manifest", manifestPath, "-root", dir,
		filepath.Join(dir, "not-listed.txt"))
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (empty result set must never succeed); stdout: %s", code, stdout)
	}
	if !strings.Contains(stdout, "0 of 0 artifacts verified") {
		t.Errorf("report should show zero verified artifacts: %s", stdout)
	}
}

// TestVerifyZeroTargetSubsetIsNotSilentSuccess is the companion check: even
// with a well-formed manifest present, an empty selection must fail loudly
// rather than print VERIFICATION PASSED.
func TestVerifyZeroTargetSubsetIsNotSilentSuccess(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("a"))
	manifestPath := filepath.Join(dir, "SHA256SUMS")
	writeFile(t, manifestPath, []byte(abcDigest+"  a.txt\n"))

	code, stdout, _ := runCLI(t, "verify", "-manifest", manifestPath, "-root", dir,
		filepath.Join(dir, "ghost.txt"), filepath.Join(dir, "phantom.txt"))
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stdout: %s", code, stdout)
	}
	if strings.Contains(stdout, "VERIFICATION PASSED") {
		t.Errorf("empty selection must not pass: %s", stdout)
	}
}

// TestVersionFlagIsUsageError pins the real CLI contract (Phase 12 Review
// Three, resolution record): version information is exposed through the
// `version` subcommand, not through a `--version` flag. Unknown flags are
// usage errors and must exit 2 per the exit-code contract. The parent review
// record claimed `airlock --version` prints a build timestamp and git commit;
// that is not this binary's behaviour. This test keeps documentation honest:
// any future change to this contract must be deliberate and come with doc
// updates.
func TestVersionFlagIsUsageError(t *testing.T) {
	for _, arg := range []string{"--version", "-version"} {
		code, stdout, stderr := runCLI(t, arg)
		if code != 2 {
			t.Errorf("airlock %s: exit = %d, want 2 (usage error); stdout: %s", arg, code, stdout)
		}
		if !strings.Contains(stdout+stderr, "unknown command") {
			t.Errorf("airlock %s: expected unknown-command usage error, got: %s%s", arg, stdout, stderr)
		}
	}
	// The supported form remains the version subcommand.
	code, stdout, _ := runCLI(t, "version")
	if code != 0 || !strings.HasPrefix(strings.TrimSpace(stdout), "airlock ") {
		t.Errorf("airlock version: exit = %d, stdout = %q; want exit 0 and an %q prefix", code, stdout, "airlock ")
	}
}
