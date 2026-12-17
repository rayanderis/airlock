package checksum

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Known-answer test vectors (FIPS 180-4 / standard SHA-256 test vectors).
func TestHashBytesKnownVectors(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"The quick brown fox jumps over the lazy dog",
			"d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"},
	}
	for _, c := range cases {
		if got := HashBytes([]byte(c.input)); got != c.want {
			t.Errorf("HashBytes(%q) = %s, want %s", c.input, got, c.want)
		}
	}
}

func TestHashFileMatchesHashBytes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "artifact.bin")
	data := []byte("airlock milestone 1 payload\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := HashFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := HashBytes(data)
	if got != want {
		t.Errorf("HashFile = %s, want %s", got, want)
	}
}

func TestHashFileLargeStream(t *testing.T) {
	// 8 MiB of pseudo-random-ish data; streaming must not buffer it all and
	// must produce the same digest as hashing the same bytes in memory.
	dir := t.TempDir()
	path := filepath.Join(dir, "big.bin")
	chunk := []byte(strings.Repeat("0123456789abcdef", 4096)) // 64 KiB
	if err := os.WriteFile(path, chunk, 0o600); err != nil {
		t.Fatal(err)
	}
	// Append to reach 8 MiB.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	written := int64(len(chunk))
	for written < 8*1024*1024 {
		if _, err := f.Write(chunk); err != nil {
			t.Fatal(err)
		}
		written += int64(len(chunk))
	}
	f.Close()

	got, err := HashFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Compute expected by hashing the exact byte content.
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != HashBytes(content) {
		t.Errorf("streamed digest mismatch for 8 MiB file")
	}
	if len(got) != HexLength {
		t.Errorf("digest length = %d, want %d", len(got), HexLength)
	}
}

func TestHashFileMissing(t *testing.T) {
	if _, err := HashFile(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestValidHexDigest(t *testing.T) {
	valid := HashBytes([]byte("abc"))
	if !ValidHexDigest(valid) {
		t.Errorf("valid digest rejected")
	}
	if ValidHexDigest(strings.ToUpper(valid)) {
		t.Errorf("uppercase digest accepted; canonical form is lowercase")
	}
	if ValidHexDigest(valid[:len(valid)-1]) {
		t.Errorf("short digest accepted")
	}
	if ValidHexDigest(valid + "0") {
		t.Errorf("long digest accepted")
	}
	if ValidHexDigest(strings.Replace(valid, "a", "z", 1)) {
		t.Errorf("non-hex digest accepted")
	}
	if ValidHexDigest("") {
		t.Errorf("empty digest accepted")
	}
}

func TestVerifyDigest(t *testing.T) {
	d := HashBytes([]byte("payload"))
	if err := VerifyDigest("f", d, d); err != nil {
		t.Errorf("matching digests rejected: %v", err)
	}
	other := HashBytes([]byte("payload2"))
	err := VerifyDigest("f", d, other)
	if !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("mismatch error = %v, want ErrDigestMismatch", err)
	}
	if err := VerifyDigest("f", "not-hex", d); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("non-hex expected digest should yield ErrDigestMismatch, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// SHA-512 support (milestone 02a)
// ---------------------------------------------------------------------------

// Known-answer test vectors for SHA-512. The literals below were captured
// from coreutils sha512sum(1) on the development host and match the NIST
// FIPS 180-4 examples; TestInteropCoreutilsSHA512sum cross-checks them
// against the system binary at test time.
func TestHashBytesKnownVectorsSHA512(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"},
		{"abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"},
		{"The quick brown fox jumps over the lazy dog",
			"07e547d9586f6a73f73fbac0435ed76951218fb7d0c8d788a309d785436bbb642e93a252a954f23912547d1e8a3b5ed6e1bfd7097821233fa0538f3db854fee6"},
	}
	for _, c := range cases {
		got, err := HashBytesWith(SHA512, []byte(c.input))
		if err != nil {
			t.Fatalf("HashBytesWith(sha512, %q): %v", c.input, err)
		}
		if got != c.want {
			t.Errorf("SHA-512(%q) = %s, want %s", c.input, got, c.want)
		}
		if len(got) != HexLengthSHA512 {
			t.Errorf("SHA-512(%q) hex length = %d, want %d", c.input, len(got), HexLengthSHA512)
		}
	}
}

func TestParseAlgorithm(t *testing.T) {
	for _, name := range []string{"sha256", "SHA256", "sha-256", "  sha256 "} {
		if got, err := ParseAlgorithm(name); err != nil || got != SHA256 {
			t.Errorf("ParseAlgorithm(%q) = %q, %v", name, got, err)
		}
	}
	for _, name := range []string{"sha512", "SHA512", "sha-512"} {
		if got, err := ParseAlgorithm(name); err != nil || got != SHA512 {
			t.Errorf("ParseAlgorithm(%q) = %q, %v", name, got, err)
		}
	}
	for _, name := range []string{"", "md5", "sha1", "sha3-256", "blake2b", "sha256x"} {
		if got, err := ParseAlgorithm(name); err == nil {
			t.Errorf("ParseAlgorithm(%q) = %q, want error", name, got)
		}
	}
}

func TestAlgorithmHexLength(t *testing.T) {
	if SHA256.HexLength() != 64 || SHA512.HexLength() != 128 {
		t.Errorf("hex lengths: sha256=%d sha512=%d", SHA256.HexLength(), SHA512.HexLength())
	}
	if Algorithm("bogus").HexLength() != 0 {
		t.Error("unknown algorithm must report hex length 0")
	}
	if _, err := Algorithm("bogus").New(); err == nil {
		t.Error("unknown algorithm New() must fail explicitly")
	}
}

func TestHashFileSHA512Streaming(t *testing.T) {
	// 1 MiB of deterministic data; streaming must match in-memory hashing and
	// produce a 128-hex-char digest.
	dir := t.TempDir()
	path := filepath.Join(dir, "big512.bin")
	chunk := []byte(strings.Repeat("0123456789abcdef", 512)) // 8 KiB
	if err := os.WriteFile(path, chunk, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	written := int64(len(chunk))
	for written < 1024*1024 {
		if _, err := f.Write(chunk); err != nil {
			t.Fatal(err)
		}
		written += int64(len(chunk))
	}
	f.Close()

	got, err := HashFileWith(SHA512, path)
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := HashBytesWith(SHA512, content)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Error("streamed SHA-512 digest mismatch for 1 MiB file")
	}
	if len(got) != HexLengthSHA512 {
		t.Errorf("digest length = %d, want %d", len(got), HexLengthSHA512)
	}
	// SHA-256 and SHA-512 digests of the same file must differ and must both
	// be well-formed: algorithm selection must not be a no-op.
	got256, err := HashFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got256 == got || len(got256) != HexLength {
		t.Error("SHA-256 path regressed")
	}
}

func TestHashFileWithUnknownAlgorithm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := HashFileWith(Algorithm("bogus"), path); err == nil {
		t.Fatal("expected explicit error for unknown algorithm")
	}
	if _, err := HashBytesWith(Algorithm("bogus"), []byte("x")); err == nil {
		t.Fatal("expected explicit error for unknown algorithm")
	}
}

func TestValidDigestAndDetectAlgorithm(t *testing.T) {
	d256 := HashBytes([]byte("abc"))
	d512, err := HashBytesWith(SHA512, []byte("abc"))
	if err != nil {
		t.Fatal(err)
	}
	if len(d256) != 64 || len(d512) != 128 {
		t.Fatalf("test vectors wrong length: %d/%d", len(d256), len(d512))
	}

	// ValidDigest enforces per-algorithm length.
	if !ValidDigest(d256, SHA256) || !ValidDigest(d512, SHA512) {
		t.Error("valid digests rejected")
	}
	if ValidDigest(d512, SHA256) || ValidDigest(d256, SHA512) {
		t.Error("cross-length digest accepted")
	}
	if ValidDigest(strings.ToUpper(d512), SHA512) {
		t.Error("uppercase SHA-512 digest accepted")
	}
	if ValidDigest(d512[:127], SHA512) || ValidDigest(d512+"0", SHA512) {
		t.Error("wrong-length SHA-512 digest accepted")
	}
	if ValidDigest("", SHA256) || ValidDigest(strings.Repeat("z", 128), SHA512) {
		t.Error("garbage digest accepted")
	}
	if ValidDigest(d512, Algorithm("bogus")) {
		t.Error("unknown algorithm must not validate digests")
	}

	// DetectAlgorithm identifies by length, rejects anything else.
	if a, ok := DetectAlgorithm(d256); !ok || a != SHA256 {
		t.Errorf("DetectAlgorithm(64) = %q, %v", a, ok)
	}
	if a, ok := DetectAlgorithm(d512); !ok || a != SHA512 {
		t.Errorf("DetectAlgorithm(128) = %q, %v", a, ok)
	}
	for _, bad := range []string{"", d512[:63], d512[:127], d512 + "0",
		strings.Repeat("a", 63), strings.ToUpper(d512), strings.Repeat("z", 128)} {
		if a, ok := DetectAlgorithm(bad); ok {
			t.Errorf("DetectAlgorithm accepted bogus digest (len %d) as %q", len(bad), a)
		}
	}
}

func TestVerifyDigestLengthMismatch(t *testing.T) {
	d256 := HashBytes([]byte("payload"))
	d512, err := HashBytesWith(SHA512, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	// A 128-char expected digest must never match a 64-char computed digest.
	if err := VerifyDigest("f", d512, d256); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("length mismatch not reported: %v", err)
	}
	if err := VerifyDigest("f", d256, d512); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("length mismatch not reported: %v", err)
	}
}

func TestNewHasherMatchesSHA256(t *testing.T) {
	// Backward-compat guarantee: the legacy SHA-256 API is unchanged.
	h := NewHasher()
	h.Write([]byte("abc"))
	if got := hex.EncodeToString(h.Sum(nil)); got != HashBytes([]byte("abc")) {
		t.Error("NewHasher diverged from HashBytes")
	}
}
