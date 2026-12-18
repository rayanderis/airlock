package main

// Phase 3 boundary tests: the CLI contract under hostile input. Errors never
// silently produce a successful result; usage errors exit 2; data problems
// exit 1; repeated runs produce byte-identical output.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func p3SkipRoot(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX chmod permission bits")
	}
	if os.Geteuid() == 0 {
		t.Skip("permission boundary tests require a non-root user")
	}
}

// TestPhase3UnreadableManifestFailsLoudly pins that a manifest the process
// cannot read produces a non-zero exit code, never a silent pass.
func TestPhase3UnreadableManifestFailsLoudly(t *testing.T) {
	p3SkipRoot(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "f.txt"), []byte("abc"))
	man := filepath.Join(dir, "m.txt")
	writeFile(t, man, []byte(abcDigest+"  f.txt\n"))
	t.Cleanup(func() { _ = os.Chmod(man, 0o644) })
	if err := os.Chmod(man, 0o000); err != nil {
		t.Fatal(err)
	}
	code, _, _ := runCLI(t, "verify", "-manifest", man)
	if code == 0 {
		t.Fatal("unreadable manifest produced exit 0")
	}
	if code != 1 && code != 2 {
		t.Fatalf("unreadable manifest exit = %d, want 1 or 2", code)
	}
}

// TestPhase3AllEntriesMismatchFails pins that a manifest where every entry
// mismatches exits 1 with an explicit failure verdict.
func TestPhase3AllEntriesMismatchFails(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("abc"))
	writeFile(t, filepath.Join(dir, "b.txt"), []byte("xyz"))
	man := filepath.Join(dir, "m")
	writeFile(t, man, []byte(emptyDigestSHA256+"  a.txt\n"+emptyDigestSHA256+"  b.txt\n"))
	code, stdout, _ := runCLI(t, "verify", "-manifest", man, "-root", dir)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stdout, "FAIL") && !strings.Contains(strings.ToUpper(stdout), "FAILED") {
		t.Errorf("stdout missing failure verdict: %q", stdout)
	}
}

// TestPhase3EmptyManifestFails pins that a zero-entry manifest is a data
// problem (exit 1), never a silent success.
func TestPhase3EmptyManifestFails(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("abc"))
	man := filepath.Join(dir, "m")
	writeFile(t, man, nil)
	code, _, _ := runCLI(t, "verify", "-manifest", man, "-root", dir)
	if code == 0 {
		t.Fatal("empty manifest produced exit 0")
	}
}

// TestPhase3OversizedManifestLineFails pins that a line beyond the 1 MiB
// scanner cap fails loudly instead of truncating or crashing.
func TestPhase3OversizedManifestLineFails(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("abc"))
	man := filepath.Join(dir, "m")
	big := strings.Repeat("a", 1024*1024) + "  a.txt"
	writeFile(t, man, []byte(big+"\n"))
	code, _, _ := runCLI(t, "verify", "-manifest", man, "-root", dir)
	if code == 0 {
		t.Fatal("oversized manifest line produced exit 0")
	}
	if code != 1 && code != 2 {
		t.Fatalf("oversized manifest line exit = %d, want 1 or 2", code)
	}
}

// TestPhase3ChecksumDeterministicAcrossRuns pins that two runs over an
// unchanged tree produce byte-identical stdout.
func TestPhase3ChecksumDeterministicAcrossRuns(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.txt", "b/c.txt", "b/d.txt"} {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(name)), []byte("abc"))
	}
	c1, s1, _ := runCLI(t, "checksum", "-dir", dir)
	c2, s2, _ := runCLI(t, "checksum", "-dir", dir)
	if c1 != 0 || c2 != 0 {
		t.Fatalf("exit codes %d %d, want 0 0", c1, c2)
	}
	if s1 != s2 {
		t.Fatal("checksum output not deterministic across runs")
	}
}

// TestPhase3OutWriteFailureIsExit2 pins that a failed manifest write (read-only
// destination directory) surfaces as exit code 2 and leaves no partial file.
func TestPhase3OutWriteFailureIsExit2(t *testing.T) {
	p3SkipRoot(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "f.txt"), []byte("abc"))
	locked := filepath.Join(dir, "locked")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(locked, "m")
	code, _, _ := runCLI(t, "checksum", "-out", out, filepath.Join(dir, "f.txt"))
	if code != 2 {
		t.Fatalf("write failure exit = %d, want 2", code)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("partial manifest left at %s (stat err = %v)", out, err)
	}
	entries, err := os.ReadDir(locked)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".airlock-manifest-") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

// TestPhase3VerifyJSONDeterministic pins that JSON output is byte-identical
// across runs for the same input.
func TestPhase3VerifyJSONDeterministic(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("abc"))
	writeFile(t, filepath.Join(dir, "empty.bin"), nil)
	man := filepath.Join(dir, "m")
	writeFile(t, man, []byte(abcDigest+"  a.txt\n"+emptyDigestSHA256+"  empty.bin\n"))
	c1, s1, _ := runCLI(t, "verify", "-format", "json", "-manifest", man, "-root", dir)
	c2, s2, _ := runCLI(t, "verify", "-format", "json", "-manifest", man, "-root", dir)
	if c1 != 0 || c2 != 0 {
		t.Fatalf("exit codes %d %d, want 0 0", c1, c2)
	}
	if s1 != s2 {
		t.Fatal("JSON output not deterministic across runs")
	}
}

func BenchmarkChecksumRun(b *testing.B) {
	dir := b.TempDir()
	args := []string{"checksum"}
	for i := 0; i < 50; i++ {
		p := filepath.Join(dir, "f"+string(rune(97+i%26))+string(rune(97+i/26)))
		if err := os.WriteFile(p, []byte("abc"), 0o644); err != nil {
			b.Fatal(err)
		}
		args = append(args, p)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if code, _ := run(args, discardWriter{}, discardWriter{}); code != 0 {
			b.Fatalf("exit %d", code)
		}
	}
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }
