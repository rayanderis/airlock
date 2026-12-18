package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const emptyDigestSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// phase2Tree builds a deterministic synthetic tree exercising unicode and
// space filenames, nested directories, an empty file and mixed content.
func phase2Tree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "top.txt"), []byte("abc"))
	writeFile(t, filepath.Join(dir, "empty.dat"), nil)
	writeFile(t, filepath.Join(dir, "sub", "nested.txt"), []byte("other"))
	writeFile(t, filepath.Join(dir, "sub", "deep", "c.log"), []byte("log contents"))
	writeFile(t, filepath.Join(dir, "日本 file.txt"), []byte("unicode"))
	writeFile(t, filepath.Join(dir, "spaced dir", "f file.txt"), []byte("spaces"))
	return dir
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// manifestPaths extracts the path column of each manifest line.
func manifestPaths(t *testing.T, stdout string) []string {
	t.Helper()
	if strings.TrimSpace(stdout) == "" {
		return nil
	}
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	paths := make([]string, 0, len(lines))
	for _, l := range lines {
		_, p, ok := strings.Cut(l, "  ")
		if !ok {
			t.Fatalf("malformed manifest line %q", l)
		}
		paths = append(paths, p)
	}
	return paths
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestChecksumDirRecursiveManifest(t *testing.T) {
	dir := phase2Tree(t)
	code, stdout, stderr := runCLI(t, "checksum", "-dir", dir)
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	want := []string{
		emptyDigestSHA256 + "  empty.dat",
		sha256Hex("spaces") + "  spaced dir/f file.txt",
		sha256Hex("log contents") + "  sub/deep/c.log",
		sha256Hex("other") + "  sub/nested.txt",
		abcDigest + "  top.txt",
		sha256Hex("unicode") + "  日本 file.txt",
	}
	got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("manifest mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestChecksumDirDeterministicAndOutFlag(t *testing.T) {
	dir := phase2Tree(t)
	c1, o1, _ := runCLI(t, "checksum", "-dir", dir)
	c2, o2, _ := runCLI(t, "checksum", "-dir", dir)
	if c1 != 0 || c2 != 0 {
		t.Fatalf("exit codes %d %d", c1, c2)
	}
	if o1 != o2 {
		t.Errorf("non-deterministic output:\n%q\n%q", o1, o2)
	}
	out := filepath.Join(t.TempDir(), "SHA256SUMS")
	c3, o3, _ := runCLI(t, "checksum", "-dir", dir, "-out", out)
	if c3 != 0 {
		t.Fatalf("exit %d", c3)
	}
	if o3 != "" {
		t.Errorf("expected empty stdout with -out, got %q", o3)
	}
	content, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != o1 {
		t.Errorf("-out file differs from plain run:\nfile: %q\nstdout: %q", content, o1)
	}
}

func TestChecksumDirExcludeBasenameAtAnyDepth(t *testing.T) {
	dir := phase2Tree(t)
	code, stdout, _ := runCLI(t, "checksum", "-dir", dir, "-exclude", "*.log")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	got := manifestPaths(t, stdout)
	want := []string{"empty.dat", "spaced dir/f file.txt", "sub/nested.txt", "top.txt", "日本 file.txt"}
	if !equalStrings(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestChecksumDirExcludePathPattern(t *testing.T) {
	dir := phase2Tree(t)
	// "sub/*" is a path pattern. It matches the directory sub/deep, and a
	// matching directory prunes its whole subtree, so both sub/nested.txt and
	// sub/deep/c.log are excluded.
	code, stdout, _ := runCLI(t, "checksum", "-dir", dir, "-exclude", "sub/*")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	got := manifestPaths(t, stdout)
	want := []string{"empty.dat", "spaced dir/f file.txt", "top.txt", "日本 file.txt"}
	if !equalStrings(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestChecksumDirExcludeRequiresDir(t *testing.T) {
	dir := phase2Tree(t)
	code, _, stderr := runCLI(t, "checksum", "-exclude", "*.log", filepath.Join(dir, "top.txt"))
	if code != 2 {
		t.Fatalf("exit %d, want 2; stderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, "-exclude requires -dir") {
		t.Errorf("stderr missing explanation: %s", stderr)
	}
}

func TestChecksumDirRejectsExplicitFiles(t *testing.T) {
	dir := phase2Tree(t)
	code, _, stderr := runCLI(t, "checksum", "-dir", dir, filepath.Join(dir, "top.txt"))
	if code != 2 {
		t.Fatalf("exit %d, want 2; stderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, "-dir") {
		t.Errorf("stderr missing explanation: %s", stderr)
	}
}

func TestChecksumDirEmptyTree(t *testing.T) {
	dir := t.TempDir()
	code, stdout, stderr := runCLI(t, "checksum", "-dir", dir)
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	if stdout != "" {
		t.Errorf("want empty manifest, got %q", stdout)
	}
}

func TestChecksumDirMissingRoot(t *testing.T) {
	code, _, stderr := runCLI(t, "checksum", "-dir", filepath.Join(t.TempDir(), "nonexistent-xyz"))
	if code != 1 {
		t.Fatalf("exit %d, want 1; stderr: %s", code, stderr)
	}
}

func TestChecksumDirBadExcludePattern(t *testing.T) {
	dir := phase2Tree(t)
	code, _, stderr := runCLI(t, "checksum", "-dir", dir, "-exclude", "[")
	if code != 2 {
		t.Fatalf("exit %d, want 2; stderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, "exclusion pattern") {
		t.Errorf("stderr missing explanation: %s", stderr)
	}
}

func TestChecksumDirSHA512(t *testing.T) {
	dir := phase2Tree(t)
	code, stdout, _ := runCLI(t, "checksum", "-dir", dir, "-algo", "sha512")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if len(got) != 6 {
		t.Fatalf("got %d lines, want 6: %q", len(got), got)
	}
	for _, l := range got {
		digest := strings.SplitN(l, "  ", 2)[0]
		if len(digest) != 128 {
			t.Errorf("digest not 128 hex chars: %q", l)
		}
	}
	if !strings.Contains(stdout, abcDigestSHA512+"  top.txt") {
		t.Errorf("sha512 KAT line missing:\n%s", stdout)
	}
}

func TestChecksumDirSymlinkToFile(t *testing.T) {
	dir := phase2Tree(t)
	target := filepath.Join(dir, "top.txt")
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runCLI(t, "checksum", "-dir", dir)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(stdout, abcDigest+"  link.txt") {
		t.Errorf("symlink to file not enumerated with target digest:\n%s", stdout)
	}
	// The manifest must verify cleanly against the same tree.
	manifest := filepath.Join(t.TempDir(), "SHA256SUMS")
	if err := os.WriteFile(manifest, []byte(stdout), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-strict")
	if code != 0 {
		t.Fatalf("verify exit %d, stderr: %s", code, stderr)
	}
}

func TestChecksumDirSymlinkToDirFailsExplicitly(t *testing.T) {
	dir := phase2Tree(t)
	link := filepath.Join(dir, "linkdir")
	if err := os.Symlink(target(t, dir), link); err != nil {
		t.Fatal(err)
	}
	// Policy (interim, until Phase 3): symlinked directories are enumerated as
	// entries but never followed; hashing a directory fails loudly, so the run
	// must exit 1 (data problem) rather than silently skip or exit 2.
	code, _, stderr := runCLI(t, "checksum", "-dir", dir)
	if code != 1 {
		t.Fatalf("exit %d, want 1; stderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, "linkdir") {
		t.Errorf("stderr does not name the offending entry: %s", stderr)
	}
}

func target(t *testing.T, dir string) string {
	t.Helper()
	return filepath.Join(dir, "sub")
}

func TestVerifyStrictUnexpectedFails(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "good.txt"), []byte("abc"))
	writeFile(t, filepath.Join(dir, "sub", "nested.txt"), []byte("other"))
	manifest := filepath.Join(t.TempDir(), "SHA256SUMS")
	if code, _, _ := runCLI(t, "checksum", "-dir", dir, "-out", manifest); code != 0 {
		t.Fatalf("checksum exit %d", code)
	}
	writeFile(t, filepath.Join(dir, "extra.dat"), []byte("extra"))
	code, stdout, _ := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-strict")
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(stdout, "UNEXPECTED") || !strings.Contains(stdout, "extra.dat") {
		t.Errorf("UNEXPECTED result missing:\n%s", stdout)
	}
	if !strings.Contains(stdout, "1 unexpected file(s) not in manifest") {
		t.Errorf("unexpected count missing:\n%s", stdout)
	}
	if !strings.Contains(stdout, "VERIFICATION FAILED") {
		t.Errorf("verdict must be FAILED:\n%s", stdout)
	}
}

func TestVerifyStrictCleanTreePasses(t *testing.T) {
	dir := phase2Tree(t)
	manifest := filepath.Join(t.TempDir(), "SHA256SUMS")
	if code, _, _ := runCLI(t, "checksum", "-dir", dir, "-out", manifest); code != 0 {
		t.Fatalf("checksum exit %d", code)
	}
	code, stdout, _ := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-strict")
	if code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	if !strings.Contains(stdout, "VERIFICATION PASSED") {
		t.Errorf("verdict missing:\n%s", stdout)
	}
	if strings.Contains(stdout, "UNEXPECTED") {
		t.Errorf("unexpected UNEXPECTED lines:\n%s", stdout)
	}
	// Unicode and space filenames must survive the full round trip.
	for _, p := range []string{"日本 file.txt", "spaced dir/f file.txt", "empty.dat"} {
		if !strings.Contains(stdout, p) {
			t.Errorf("path %q missing from report:\n%s", p, stdout)
		}
	}
}

func TestVerifyStrictExcludeSilencesUnexpected(t *testing.T) {
	dir := phase2Tree(t)
	manifest := filepath.Join(t.TempDir(), "SHA256SUMS")
	if code, _, _ := runCLI(t, "checksum", "-dir", dir, "-out", manifest); code != 0 {
		t.Fatalf("checksum exit %d", code)
	}
	writeFile(t, filepath.Join(dir, "extra.dat"), []byte("extra"))
	if code, _, _ := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-strict"); code != 1 {
		t.Fatalf("without exclude: exit %d, want 1", code)
	}
	code, stdout, _ := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-strict", "-exclude", "extra.dat")
	if code != 0 {
		t.Fatalf("with exclude: exit %d, want 0; stdout: %s", code, stdout)
	}
	if !strings.Contains(stdout, "VERIFICATION PASSED") {
		t.Errorf("verdict missing:\n%s", stdout)
	}
}

func TestVerifyStrictExcludeRequiresStrict(t *testing.T) {
	dir := phase2Tree(t)
	manifest := filepath.Join(t.TempDir(), "SHA256SUMS")
	if code, _, _ := runCLI(t, "checksum", "-dir", dir, "-out", manifest); code != 0 {
		t.Fatalf("checksum exit %d", code)
	}
	code, _, stderr := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-exclude", "*.log")
	if code != 2 {
		t.Fatalf("exit %d, want 2; stderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, "-exclude requires -strict") {
		t.Errorf("stderr missing explanation: %s", stderr)
	}
}

func TestVerifyStrictQuietAndVerbose(t *testing.T) {
	dir := phase2Tree(t)
	manifest := filepath.Join(t.TempDir(), "SHA256SUMS")
	if code, _, _ := runCLI(t, "checksum", "-dir", dir, "-out", manifest); code != 0 {
		t.Fatalf("checksum exit %d", code)
	}
	writeFile(t, filepath.Join(dir, "extra.dat"), []byte("extra"))

	// quiet: no per-result lines, but summary and verdict still print.
	code, q, _ := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-strict", "-quiet")
	if code != 1 {
		t.Fatalf("quiet exit %d, want 1", code)
	}
	if strings.Contains(q, "OK ") || strings.Contains(q, "UNEXPECTED") {
		t.Errorf("quiet mode leaked per-result lines:\n%s", q)
	}
	if !strings.Contains(q, "6 of 7 artifacts verified") {
		t.Errorf("quiet summary missing counts:\n%s", q)
	}
	if !strings.Contains(q, "1 unexpected file(s) not in manifest") || !strings.Contains(q, "VERIFICATION FAILED") {
		t.Errorf("quiet mode must still report failure:\n%s", q)
	}

	// verbose: full digests instead of truncated ones.
	code, v, _ := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-strict", "-verbose")
	if code != 1 {
		t.Fatalf("verbose exit %d, want 1", code)
	}
	if !strings.Contains(v, abcDigest) {
		t.Errorf("verbose mode should print full digests:\n%s", v)
	}

	// mutually exclusive.
	if code, _, _ := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-strict", "-quiet", "-verbose"); code != 2 {
		t.Fatalf("quiet+verbose exit %d, want 2", code)
	}
}

func TestVerifyStrictJSONUnexpected(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "good.txt"), []byte("abc"))
	writeFile(t, filepath.Join(dir, "sub", "nested.txt"), []byte("other"))
	manifest := filepath.Join(t.TempDir(), "SHA256SUMS")
	if code, _, _ := runCLI(t, "checksum", "-dir", dir, "-out", manifest); code != 0 {
		t.Fatalf("checksum exit %d", code)
	}
	writeFile(t, filepath.Join(dir, "extra.dat"), []byte("extra"))
	code, stdout, _ := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-strict", "-format", "json")
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	var doc struct {
		Tool    string `json:"tool"`
		Version string `json:"version"`
		Results []struct {
			Path      string `json:"path"`
			Status    string `json:"status"`
			Algorithm string `json:"algorithm"`
			Detail    string `json:"detail"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout)
	}
	if doc.Tool != "airlock" {
		t.Errorf("tool = %q", doc.Tool)
	}
	var unexpected, ok int
	for _, r := range doc.Results {
		switch r.Status {
		case "unexpected":
			unexpected++
			if r.Path != "extra.dat" {
				t.Errorf("unexpected path = %q", r.Path)
			}
		case "ok":
			ok++
		}
	}
	if unexpected != 1 || ok != 2 {
		t.Errorf("unexpected=%d ok=%d, want 1/2", unexpected, ok)
	}
}

func TestVerifyStrictAbsoluteManifestPaths(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "good.txt"), []byte("abc"))
	manifest := filepath.Join(t.TempDir(), "SHA256SUMS")
	// Explicit absolute file arguments produce a manifest with absolute paths.
	code, _, _ := runCLI(t, "checksum", "-out", manifest, filepath.Join(dir, "good.txt"))
	if code != 0 {
		t.Fatalf("checksum exit %d", code)
	}
	content, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), filepath.ToSlash(filepath.Join(dir, "good.txt"))) {
		t.Fatalf("expected absolute path in manifest, got %q", content)
	}
	// verify -strict must map absolute manifest paths back to root-relative
	// keys, so the tree is complete and verification passes.
	code, out, _ := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-strict")
	if code != 0 {
		t.Fatalf("exit %d, want 0; stdout: %s", code, out)
	}
	if strings.Contains(out, "UNEXPECTED") {
		t.Errorf("absolute paths should map to known entries:\n%s", out)
	}
}

func TestVerifyStrictMissingRoot(t *testing.T) {
	dir := phase2Tree(t)
	manifest := filepath.Join(t.TempDir(), "SHA256SUMS")
	if code, _, _ := runCLI(t, "checksum", "-dir", dir, "-out", manifest); code != 0 {
		t.Fatalf("checksum exit %d", code)
	}
	code, _, stderr := runCLI(t, "verify", "-manifest", manifest, "-root", filepath.Join(dir, "nonexistent-xyz"), "-strict")
	if code != 1 {
		t.Fatalf("exit %d, want 1; stderr: %s", code, stderr)
	}
}

func TestChecksumDedupesDuplicateExplicitArgs(t *testing.T) {
	dir := phase2Tree(t)
	f := filepath.Join(dir, "top.txt")
	code, stdout, _ := runCLI(t, "checksum", f, f)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if n := len(strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")); n != 1 {
		t.Errorf("got %d lines, want 1 (deduped): %q", n, stdout)
	}
}
