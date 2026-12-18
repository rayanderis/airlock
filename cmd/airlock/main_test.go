package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"airlock/internal/report"
)

// runCLI invokes the CLI entry point capturing stdout/stderr and the exit code.
func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code, _ = run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func writeFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

const abcDigest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

func TestNoArgsIsUsageError(t *testing.T) {
	code, _, stderr := runCLI(t)
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, "Usage") {
		t.Errorf("usage not printed: %s", stderr)
	}
}

func TestUnknownCommand(t *testing.T) {
	code, _, _ := runCLI(t, "frobnicate")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestChecksumKnownVector(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "abc.txt")
	writeFile(t, f, []byte("abc"))

	code, stdout, _ := runCLI(t, "checksum", f)
	if code != 0 {
		t.Fatalf("exit = %d, stdout = %s", code, stdout)
	}
	if !strings.HasPrefix(stdout, abcDigest+"  ") {
		t.Errorf("unexpected manifest line: %q", stdout)
	}
	if !strings.HasSuffix(strings.TrimSpace(stdout), "abc.txt") {
		t.Errorf("path missing from manifest: %q", stdout)
	}
}

func TestChecksumDeterministicAndSorted(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "b.txt"), []byte("b"))
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("a"))

	_, first, _ := runCLI(t, "checksum",
		filepath.Join(dir, "b.txt"), filepath.Join(dir, "a.txt"))
	_, second, _ := runCLI(t, "checksum",
		filepath.Join(dir, "a.txt"), filepath.Join(dir, "b.txt"))
	if first != second {
		t.Errorf("checksum output not deterministic:\n%s\n---\n%s", first, second)
	}
	lines := strings.Split(strings.TrimSpace(first), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "a.txt") || !strings.Contains(lines[1], "b.txt") {
		t.Errorf("manifest not sorted by path:\n%s", first)
	}
}

func TestChecksumMissingFileFails(t *testing.T) {
	dir := t.TempDir()
	code, _, stderr := runCLI(t, "checksum", filepath.Join(dir, "ghost"))
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (incomplete verification must not succeed)", code)
	}
	if !strings.Contains(stderr, "ghost") {
		t.Errorf("error should name the file: %s", stderr)
	}
}

func TestChecksumOutFlag(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "abc.txt")
	writeFile(t, f, []byte("abc"))
	out := filepath.Join(dir, "SHA256SUMS")

	code, stdout, _ := runCLI(t, "checksum", "-out", out, f)
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if stdout != "" {
		t.Errorf("expected empty stdout with -out, got %q", stdout)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), abcDigest) {
		t.Errorf("manifest file wrong: %q", data)
	}
}

func setupTree(t *testing.T) (dir string, manifestPath string) {
	t.Helper()
	dir = t.TempDir()
	writeFile(t, filepath.Join(dir, "good.txt"), []byte("abc"))
	writeFile(t, filepath.Join(dir, "sub", "nested.txt"), []byte("other"))
	manifestPath = filepath.Join(dir, "SHA256SUMS")

	code, _, _ := runCLI(t, "checksum", "-out", manifestPath,
		filepath.Join(dir, "good.txt"), filepath.Join(dir, "sub", "nested.txt"))
	if code != 0 {
		t.Fatalf("checksum setup failed: %d", code)
	}
	return dir, manifestPath
}

func TestVerifyHappyPath(t *testing.T) {
	dir, manifestPath := setupTree(t)
	code, stdout, _ := runCLI(t, "verify", "-manifest", manifestPath, "-root", dir)
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stdout:\n%s", code, stdout)
	}
	if !strings.Contains(stdout, "2 of 2 artifacts verified") ||
		!strings.Contains(stdout, "VERIFICATION PASSED") {
		t.Errorf("unexpected report:\n%s", stdout)
	}
}

func TestVerifyTamperedFileFails(t *testing.T) {
	dir, manifestPath := setupTree(t)
	writeFile(t, filepath.Join(dir, "good.txt"), []byte("abc-tampered"))

	code, stdout, _ := runCLI(t, "verify", "-manifest", manifestPath, "-root", dir)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stdout, "MISMATCH") || !strings.Contains(stdout, "VERIFICATION FAILED") {
		t.Errorf("tamper not reported:\n%s", stdout)
	}
}

func TestVerifyMissingFileFails(t *testing.T) {
	dir, manifestPath := setupTree(t)
	if err := os.Remove(filepath.Join(dir, "good.txt")); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runCLI(t, "verify", "-manifest", manifestPath, "-root", dir)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stdout, "MISSING") || !strings.Contains(stdout, "VERIFICATION FAILED") {
		t.Errorf("missing file not reported:\n%s", stdout)
	}
}

func TestVerifyMalformedManifestFails(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.txt")
	writeFile(t, bad, []byte("not-a-digest  x.txt\n"))
	code, _, _ := runCLI(t, "verify", "-manifest", bad, "-root", dir)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
}

func TestVerifyMissingManifestFile(t *testing.T) {
	dir := t.TempDir()
	code, _, _ := runCLI(t, "verify", "-manifest", filepath.Join(dir, "nope"), "-root", dir)
	if code != 1 && code != 2 {
		t.Fatalf("exit = %d, want 1 or 2", code)
	}
}

func TestVerifyRequiresManifestFlag(t *testing.T) {
	code, _, _ := runCLI(t, "verify")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestVerifyJSONFormat(t *testing.T) {
	dir, manifestPath := setupTree(t)
	code, stdout, _ := runCLI(t, "verify", "-manifest", manifestPath, "-root", dir, "-format", "json")
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	var doc struct {
		Tool    string          `json:"tool"`
		Results []report.Result `json:"results"`
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout)
	}
	if len(doc.Results) != 2 {
		t.Errorf("results = %d, want 2", len(doc.Results))
	}
	for _, r := range doc.Results {
		if r.Status != report.StatusOK {
			t.Errorf("result not OK: %+v", r)
		}
	}
}

func TestVerifyUnknownFormatIsUsageError(t *testing.T) {
	dir, manifestPath := setupTree(t)
	code, _, _ := runCLI(t, "verify", "-manifest", manifestPath, "-root", dir, "-format", "xml")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestVerifyExplicitFilesFilterManifest(t *testing.T) {
	dir, manifestPath := setupTree(t)
	code, stdout, _ := runCLI(t, "verify", "-manifest", manifestPath, "-root", dir,
		filepath.Join(dir, "good.txt"))
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if strings.Contains(stdout, "nested.txt") {
		t.Errorf("filtered file should not appear:\n%s", stdout)
	}
	if !strings.Contains(stdout, "1 of 1 artifacts verified") {
		t.Errorf("unexpected count:\n%s", stdout)
	}
}

func TestVersionCommand(t *testing.T) {
	code, stdout, _ := runCLI(t, "version")
	if code != 0 || !strings.Contains(stdout, "airlock") {
		t.Fatalf("exit = %d, stdout = %q", code, stdout)
	}
}

// ---------------------------------------------------------------------------
// SHA-512 / multi-file hashing (milestone 02a)
// ---------------------------------------------------------------------------

const abcDigestSHA512 = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"   // sha512sum("abc"), 128 hex chars
const emptyDigestSHA512 = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e" // sha512sum(/dev/null), 128 hex chars

func TestChecksumSHA512AlgoFlag(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "abc.txt")
	writeFile(t, f, []byte("abc"))

	code, stdout, _ := runCLI(t, "checksum", "-algo", "sha512", f)
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.HasPrefix(stdout, abcDigestSHA512+"  ") {
		t.Errorf("stdout = %q, want prefix %q", stdout, abcDigestSHA512)
	}
	if len(strings.Fields(stdout)[0]) != 128 {
		t.Errorf("digest length = %d, want 128", len(strings.Fields(stdout)[0]))
	}
	// Default algorithm must remain SHA-256 (backward compatibility).
	code, stdout, _ = runCLI(t, "checksum", f)
	if code != 0 || !strings.HasPrefix(stdout, abcDigest+"  ") {
		t.Errorf("default algo changed: exit = %d, stdout = %q", code, stdout)
	}
}

func TestChecksumSHA512MultiFileDeterministic(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "b.txt"), []byte("beta"))
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("alpha"))
	writeFile(t, filepath.Join(dir, "sub dir", "c file.txt"), []byte("abc"))
	empty := filepath.Join(dir, "empty.bin")
	writeFile(t, empty, nil)

	code, stdout, _ := runCLI(t, "checksum", "-algo", "sha512",
		filepath.Join(dir, "b.txt"), filepath.Join(dir, "a.txt"),
		filepath.Join(dir, "sub dir", "c file.txt"), empty)
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("lines = %d, want 4", len(lines))
	}
	// Sorted by path; deterministic across runs.
	_, out2, _ := runCLI(t, "checksum", "-algo", "sha512",
		filepath.Join(dir, "b.txt"), filepath.Join(dir, "a.txt"),
		filepath.Join(dir, "sub dir", "c file.txt"), empty)
	if out2 != stdout {
		t.Error("checksum output not deterministic")
	}
	// Empty file digests to the canonical SHA-512 of the empty string.
	for _, l := range lines {
		fields := strings.SplitN(l, "  ", 2)
		if fields[1] == empty {
			if fields[0] != emptyDigestSHA512 {
				t.Errorf("empty file digest = %s", fields[0])
			}
		}
		if fields[1] == filepath.Join(dir, "sub dir", "c file.txt") && fields[0] != abcDigestSHA512 {
			t.Errorf("abc file digest = %s", fields[0])
		}
	}
}

func TestChecksumInvalidAlgoIsUsageError(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "abc.txt")
	writeFile(t, f, []byte("abc"))
	code, _, _ := runCLI(t, "checksum", "-algo", "md5", f)
	if code != 2 {
		t.Errorf("exit = %d, want 2 (usage error)", code)
	}
	// Case-insensitive and hyphen-tolerant names are accepted.
	code, stdout, _ := runCLI(t, "checksum", "-algo", "SHA-512", f)
	if code != 0 || !strings.HasPrefix(stdout, abcDigestSHA512+"  ") {
		t.Errorf("SHA-512 alias failed: exit = %d", code)
	}
}

func TestVerifySHA512RoundTrip(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	writeFile(t, filepath.Join(tree, "app.bin"), []byte("abc"))
	writeFile(t, filepath.Join(tree, "other.bin"), []byte("beta"))

	manifestPath := filepath.Join(dir, "SHA512SUMS")
	code, _, _ := runCLI(t, "checksum", "-algo", "sha512",
		filepath.Join(tree, "app.bin"), filepath.Join(tree, "other.bin"))
	if code != 0 {
		t.Fatalf("checksum exit = %d", code)
	}
	writeFile(t, manifestPath, nil) // ensure parent exists (no-op)
	// Re-run writing manifest via -out for determinism.
	code, _, _ = runCLI(t, "checksum", "-algo", "sha512", "-out", manifestPath,
		filepath.Join(tree, "app.bin"), filepath.Join(tree, "other.bin"))
	if code != 0 {
		t.Fatalf("checksum -out exit = %d", code)
	}

	// Verify with explicit files: pass.
	code, stdout, _ := runCLI(t, "verify", "-manifest", manifestPath, "-root", tree,
		filepath.Join(tree, "app.bin"))
	if code != 0 {
		t.Fatalf("verify exit = %d, stdout = %s", code, stdout)
	}
	if !strings.Contains(stdout, "VERIFICATION PASSED") {
		t.Errorf("stdout = %s", stdout)
	}
	if !strings.Contains(stdout, "sha512:") {
		t.Errorf("text report should name the algorithm: %s", stdout)
	}

	// Verify with no positional files: every manifest entry checked against -root.
	code, stdout, _ = runCLI(t, "verify", "-manifest", manifestPath, "-root", tree)
	if code != 0 || !strings.Contains(stdout, "2 of 2 artifacts verified") {
		t.Fatalf("manifest-wide verify: exit = %d, stdout = %s", code, stdout)
	}

	// Tamper: mismatch is detected, exit 1, never silent success.
	writeFile(t, filepath.Join(tree, "app.bin"), []byte("abd"))
	code, stdout, _ = runCLI(t, "verify", "-manifest", manifestPath, "-root", tree,
		filepath.Join(tree, "app.bin"))
	if code != 1 {
		t.Errorf("tampered file: exit = %d, want 1", code)
	}
	if !strings.Contains(stdout, "MISMATCH") || !strings.Contains(stdout, "VERIFICATION FAILED") {
		t.Errorf("tampered report = %s", stdout)
	}

	// Missing file: exit 1.
	os.Remove(filepath.Join(tree, "other.bin"))
	code, stdout, _ = runCLI(t, "verify", "-manifest", manifestPath, "-root", tree,
		filepath.Join(tree, "other.bin"))
	if code != 1 || !strings.Contains(stdout, "MISSING") {
		t.Errorf("missing file: exit = %d, stdout = %s", code, stdout)
	}
}

func TestVerifyMixedAlgorithmManifest(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	writeFile(t, filepath.Join(tree, "s256.bin"), []byte("abc"))
	writeFile(t, filepath.Join(tree, "s512.bin"), []byte("abc"))

	manifestPath := filepath.Join(dir, "MIXED")
	var lines []string
	for _, name := range []string{"s256.bin", "s512.bin"} {
		p := filepath.Join(tree, name)
		algo := "sha256"
		if name == "s512.bin" {
			algo = "sha512"
		}
		code, stdout, _ := runCLI(t, "checksum", "-algo", algo, p)
		if code != 0 {
			t.Fatalf("checksum %s exit = %d", name, code)
		}
		lines = append(lines, strings.TrimRight(stdout, "\n"))
	}
	writeFile(t, manifestPath, []byte(strings.Join(lines, "\n")+"\n"))

	code, stdout, _ := runCLI(t, "verify", "-manifest", manifestPath, "-root", tree)
	if code != 0 || !strings.Contains(stdout, "2 of 2 artifacts verified") {
		t.Fatalf("mixed verify: exit = %d, stdout = %s", code, stdout)
	}

	// JSON report must carry the per-entry algorithm.
	code, stdout, _ = runCLI(t, "verify", "-manifest", manifestPath, "-root", tree, "-format", "json")
	if code != 0 {
		t.Fatalf("json verify exit = %d", code)
	}
	var rep struct {
		Results []struct {
			Path      string `json:"path"`
			Status    string `json:"status"`
			Algorithm string `json:"algorithm"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("json decode: %v", err)
	}
	byPath := map[string]string{}
	for _, r := range rep.Results {
		byPath[r.Path] = r.Algorithm
	}
	if byPath[filepath.ToSlash(filepath.Join(tree, "s256.bin"))] != "sha256" || byPath[filepath.ToSlash(filepath.Join(tree, "s512.bin"))] != "sha512" {
		t.Errorf("algorithm fields = %v", byPath)
	}
}

// TestInteropCoreutils cross-checks airlock manifests against the system
// sha256sum(1)/sha512sum(1) binaries in both directions. Skipped when the
// tools are unavailable.
func TestInteropCoreutils(t *testing.T) {
	sha512sum, err512 := exec.LookPath("sha512sum")
	sha256sum, err256 := exec.LookPath("sha256sum")
	if err512 != nil && err256 != nil {
		t.Skip("no coreutils sum tools available")
	}
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	writeFile(t, filepath.Join(tree, "abc.txt"), []byte("abc"))
	writeFile(t, filepath.Join(tree, "empty.bin"), nil)
	writeFile(t, filepath.Join(tree, "sub dir", "spaced file.txt"), []byte("beta"))
	files := []string{
		filepath.Join(tree, "abc.txt"),
		filepath.Join(tree, "empty.bin"),
		filepath.Join(tree, "sub dir", "spaced file.txt"),
	}

	check := func(t *testing.T, bin string, algo string, okDigest string) {
		t.Helper()
		// airlock manifest -> coreutils -c
		manifestPath := filepath.Join(dir, "M-"+algo)
		args := append([]string{"checksum", "-algo", algo, "-out", manifestPath}, files...)
		code, _, _ := runCLI(t, args...)
		if code != 0 {
			t.Fatalf("airlock checksum %s exit = %d", algo, code)
		}
		cmd := exec.Command(bin, "-c", manifestPath)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s -c on airlock manifest failed: %v\n%s", algo, err, out)
		}
		// coreutils manifest -> airlock verify
		m2 := filepath.Join(dir, "C-"+algo)
		sumArgs := make([]string, len(files))
		for i, f := range files {
			sumArgs[i] = filepath.ToSlash(f)
		}
		out, err := exec.Command(bin, sumArgs...).Output()
		if err != nil {
			t.Fatalf("running %s: %v", bin, err)
		}
		writeFile(t, m2, out)
		code, stdout, _ := runCLI(t, "verify", "-manifest", m2, "-root", tree)
		if code != 0 {
			t.Errorf("airlock verify of %s manifest: exit = %d\n%s", algo, code, stdout)
		}
		// Tamper detection both ways.
		writeFile(t, filepath.Join(tree, "abc.txt"), []byte("tampered-"+algo))
		if out, err := exec.Command(bin, "-c", manifestPath).CombinedOutput(); err == nil {
			t.Errorf("%s -c accepted tampered file: %s", algo, out)
		}
		code, stdout, _ = runCLI(t, "verify", "-manifest", manifestPath, "-root", tree,
			filepath.Join(tree, "abc.txt"))
		if code != 1 || !strings.Contains(stdout, "MISMATCH") {
			t.Errorf("airlock verify tampered: exit = %d\n%s", code, stdout)
		}
	}

	if err256 == nil {
		check(t, sha256sum, "sha256", abcDigest)
	}
	if err512 == nil {
		check(t, sha512sum, "sha512", abcDigestSHA512)
	}
	_ = emptyDigestSHA512
}
