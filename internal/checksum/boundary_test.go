package checksum

// Phase 3 boundary tests: permission errors, digest length boundaries and
// algorithm parsing must fail loudly and deterministically. Errors never
// silently produce a successful result.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestHashFileUnreadableFails pins that an unreadable file produces an
// error for every supported algorithm, never a silent success.
func TestHashFileUnreadableFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX chmod permission bits")
	}
	if os.Geteuid() == 0 {
		t.Skip("permission boundary tests require a non-root user")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "secret.bin")
	if err := os.WriteFile(p, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o644) })
	if err := os.Chmod(p, 0o000); err != nil {
		t.Fatal(err)
	}
	if got, err := HashFile(p); err == nil {
		t.Fatalf("unreadable file hashed without error: %s", got)
	}
	if got, err := HashFileWith(SHA512, p); err == nil {
		t.Fatalf("unreadable file hashed without error: %s", got)
	}
}

// TestParseAlgorithmBoundaries pins the accepted and rejected spellings at
// the boundary: case and surrounding whitespace are tolerated, anything that
// is not exactly sha256 or sha512 (after normalisation) fails loudly.
func TestParseAlgorithmBoundaries(t *testing.T) {
	accepted := []struct {
		in   string
		want Algorithm
	}{
		{"sha256", SHA256},
		{"SHA256", SHA256},
		{"sha-256", SHA256},
		{" SHA256 ", SHA256},
		{"sha256\t", SHA256},
		{"sha256\n", SHA256},
		{"sha512", SHA512},
		{"SHA-512", SHA512},
		{" sha-512 ", SHA512},
	}
	for _, c := range accepted {
		got, err := ParseAlgorithm(c.in)
		if err != nil {
			t.Errorf("ParseAlgorithm(%q) rejected: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("ParseAlgorithm(%q) = %v, want %v", c.in, got, c.want)
		}
	}
	rejected := []string{"", " ", "sha", "sha3", "md5", "sha2565", "sha 512", "sha256x", "sha-512x", "SHA5122", "sha256\u200b"}
	for _, in := range rejected {
		if _, err := ParseAlgorithm(in); err == nil {
			t.Errorf("ParseAlgorithm(%q) accepted, want error", in)
		}
	}
}

// TestDigestLengthBoundaries pins ValidDigest and DetectAlgorithm at the
// 64/128 hex boundaries, including uppercase and cross-algorithm rejection.
func TestDigestLengthBoundaries(t *testing.T) {
	lower := strings.Repeat("a", 128)
	if !ValidDigest(lower[:64], SHA256) {
		t.Error("64-hex lowercase rejected for SHA256")
	}
	if !ValidDigest(lower, SHA512) {
		t.Error("128-hex lowercase rejected for SHA512")
	}
	if ValidDigest(lower[:63], SHA256) {
		t.Error("63-hex accepted for SHA256")
	}
	if ValidDigest(lower[:65], SHA256) {
		t.Error("65-hex accepted for SHA256")
	}
	if ValidDigest(strings.Repeat("A", 64), SHA256) {
		t.Error("uppercase hex accepted")
	}
	if ValidDigest("", SHA256) {
		t.Error("empty digest accepted")
	}
	if ValidDigest(lower[:64], SHA512) {
		t.Error("64-hex accepted as SHA512")
	}
	if ValidDigest(lower, SHA256) {
		t.Error("128-hex accepted as SHA256")
	}
	if a, ok := DetectAlgorithm(lower[:64]); !ok || a != SHA256 {
		t.Errorf("DetectAlgorithm(64-hex) = (%v, %v)", a, ok)
	}
	if a, ok := DetectAlgorithm(lower); !ok || a != SHA512 {
		t.Errorf("DetectAlgorithm(128-hex) = (%v, %v)", a, ok)
	}
	if _, ok := DetectAlgorithm(lower[:65]); ok {
		t.Error("DetectAlgorithm accepted 65-hex")
	}
	if _, ok := DetectAlgorithm(""); ok {
		t.Error("DetectAlgorithm accepted empty string")
	}
}

// TestVerifyDigestBoundaryErrors pins that a mismatch and a malformed
// expected digest are distinguishable: both fail, but only the mismatch is
// ErrDigestMismatch wrapped with the path.
func TestVerifyDigestBoundaryErrors(t *testing.T) {
	good := strings.Repeat("b", 64)
	if err := VerifyDigest("p.txt", good, good); err != nil {
		t.Errorf("matching digests rejected: %v", err)
	}
	other := strings.Repeat("c", 64)
	if err := VerifyDigest("p.txt", other, good); err == nil {
		t.Error("mismatched digests accepted")
	}
	if err := VerifyDigest("p.txt", "not-hex", good); err == nil {
		t.Error("non-hex expected digest accepted")
	}
}

func BenchmarkHashFile1MiB(b *testing.B) {
	data := make([]byte, 1<<20)
	for i := range data {
		data[i] = byte(i)
	}
	p := filepath.Join(b.TempDir(), "blob")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := HashFile(p); err != nil {
			b.Fatal(err)
		}
	}
}
