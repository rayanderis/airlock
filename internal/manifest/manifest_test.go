package manifest

import (
	"errors"
	"path/filepath"

	"airlock/internal/checksum"
	"strings"
	"testing"
)

const goodDigest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

func TestParseCoreutilsFormat(t *testing.T) {
	input := goodDigest + "  file.txt\n" +
		goodDigest + "  sub/dir file.txt\n"
	m, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(m.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(m.Entries))
	}
	if m.Entries[0].Path != "file.txt" || m.Entries[0].Digest != goodDigest {
		t.Errorf("entry 0 = %+v", m.Entries[0])
	}
}

func TestParseSingleSpaceAndBinaryMarker(t *testing.T) {
	input := goodDigest + " a.txt\n" + goodDigest + " *b.txt\n"
	m, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(m.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(m.Entries))
	}
	if m.Entries[1].Path != "b.txt" {
		t.Errorf("binary marker not stripped: %q", m.Entries[1].Path)
	}
}

func TestParseCRLF(t *testing.T) {
	input := goodDigest + "  a.txt\r\n" + goodDigest + "  b.txt\r\n"
	m, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(m.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(m.Entries))
	}
}

func TestParseRejectsHostileInput(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string // substring expected in error
	}{
		{"empty", "", "no entries"},
		{"blank line", goodDigest + "  a.txt\n\n", "empty line"},
		{"bad digest length", strings.Repeat("a", 63) + "  a.txt\n", "invalid digest"},
		{"bad digest chars", strings.Repeat("z", 64) + "  a.txt\n", "invalid digest"},
		{"uppercase digest", strings.Repeat("AB", 32) + "  a.txt\n", "invalid digest"},
		{"missing path", goodDigest + "\n", "missing path"},
		{"traversal", goodDigest + "  ../outside.txt\n", "traversal"},
		{"embedded traversal", goodDigest + "  a/../../outside.txt\n", "traversal"},
		{"duplicate path", goodDigest + "  a.txt\n" + goodDigest + "  a.txt\n", "duplicate"},
		{"control char", goodDigest + "  a\x01b.txt\n", "control character"},
		{"non-canonical", goodDigest + "  a/./b.txt\n", "canonical"},
		{"windows path", goodDigest + "  \\\\server\\share\n", "Windows-style"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(c.input))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want substring %q", err, c.want)
			}
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Errorf("error is not *ParseError: %T", err)
			}
		})
	}
}

func TestParseRejectsAllOnAnyBadLine(t *testing.T) {
	// One bad line must reject the whole manifest — no partial acceptance.
	input := goodDigest + "  a.txt\nnot-a-digest  b.txt\n"
	if _, err := Parse(strings.NewReader(input)); err == nil {
		t.Fatal("expected rejection of manifest with one bad line")
	}
}

func TestParseFileMissing(t *testing.T) {
	if _, err := ParseFile(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("expected error for missing manifest file")
	}
}

func TestSortedIsDeterministicAndNonMutating(t *testing.T) {
	input := goodDigest + "  z.txt\n" + goodDigest + "  a.txt\n" + goodDigest + "  m.txt\n"
	m, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	s := m.Sorted()
	if s[0].Path != "a.txt" || s[1].Path != "m.txt" || s[2].Path != "z.txt" {
		t.Errorf("sorted order wrong: %v", []string{s[0].Path, s[1].Path, s[2].Path})
	}
	// Original untouched.
	if m.Entries[0].Path != "z.txt" {
		t.Errorf("Sorted mutated the original manifest")
	}
}

func TestParseAllowsAbsolutePosixPaths(t *testing.T) {
	// sha256sum-compatible manifests may reference absolute paths; they are
	// used as-is by the verifier (no -root joining). Traversal and
	// non-canonical forms remain rejected.
	input := goodDigest + "  /opt/tree/app.bin\n"
	m, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("absolute POSIX path rejected: %v", err)
	}
	if m.Entries[0].Path != "/opt/tree/app.bin" {
		t.Errorf("path = %q", m.Entries[0].Path)
	}
}

// ---------------------------------------------------------------------------
// SHA-512 / multi-algorithm support (milestone 02a)
// ---------------------------------------------------------------------------

const goodDigest512 = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f" // sha512sum("abc") — 128 lowercase hex chars

func TestParseSHA512Entry(t *testing.T) {
	if len(goodDigest512) != 128 {
		t.Fatalf("test vector length = %d, want 128", len(goodDigest512))
	}
	m, err := Parse(strings.NewReader(goodDigest512 + "  bin/app\n"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(m.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(m.Entries))
	}
	e := m.Entries[0]
	if e.Digest != goodDigest512 {
		t.Errorf("digest = %q", e.Digest)
	}
	if e.Path != "bin/app" {
		t.Errorf("path = %q", e.Path)
	}
	if e.Algorithm != checksum.SHA512 {
		t.Errorf("algorithm = %q, want sha512", e.Algorithm)
	}
}

func TestParseSHA512CoreutilsFormat(t *testing.T) {
	// Two-space separator, path containing spaces, binary marker, CRLF.
	input := goodDigest512 + "  file.txt\n" +
		goodDigest512 + " *sub/dir file.txt\r\n" +
		goodDigest512 + " sub.txt"
	m, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(m.Entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(m.Entries))
	}
	for _, e := range m.Entries {
		if e.Algorithm != checksum.SHA512 {
			t.Errorf("entry %q algorithm = %q", e.Path, e.Algorithm)
		}
	}
}

func TestParseMixedAlgorithmManifest(t *testing.T) {
	input := goodDigest + "  sha256file\n" + goodDigest512 + "  sha512file\n"
	m, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(m.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(m.Entries))
	}
	byPath := map[string]checksum.Algorithm{}
	for _, e := range m.Entries {
		byPath[e.Path] = e.Algorithm
	}
	if byPath["sha256file"] != checksum.SHA256 {
		t.Errorf("sha256file algorithm = %q", byPath["sha256file"])
	}
	if byPath["sha512file"] != checksum.SHA512 {
		t.Errorf("sha512file algorithm = %q", byPath["sha512file"])
	}
	// Sorted() must still work on mixed manifests.
	sorted := m.Sorted()
	if sorted[0].Path != "sha256file" || sorted[1].Path != "sha512file" {
		t.Errorf("sorted order = %q, %q", sorted[0].Path, sorted[1].Path)
	}
}

func TestParseRejectsBadSHA512Digests(t *testing.T) {
	cases := []struct {
		name   string
		digest string
	}{
		{"too short", strings.Repeat("a", 127)},
		{"too long", strings.Repeat("a", 128) + "a"},
		{"uppercase", strings.ToUpper(goodDigest512)},
		{"non-hex", strings.Replace(goodDigest512, "a", "z", 1)},
		{"empty", ""},
	}
	for _, c := range cases {
		_, err := Parse(strings.NewReader(c.digest + "  bin/app\n"))
		if err == nil {
			t.Errorf("%s: expected rejection", c.name)
			continue
		}
		var pe *ParseError
		if !errors.As(err, &pe) {
			t.Errorf("%s: error is not *ParseError: %T", c.name, err)
			continue
		}
		if !strings.Contains(err.Error(), "invalid digest") {
			t.Errorf("%s: unexpected reason: %v", c.name, err)
		}
	}
}

func TestParseRejectsDuplicateAcrossAlgorithms(t *testing.T) {
	// The same path with two different digest algorithms is still a duplicate:
	// duplicate detection is per-path, not per (path, algorithm).
	input := goodDigest + "  bin/app\n" + goodDigest512 + "  bin/app\n"
	_, err := Parse(strings.NewReader(input))
	if err == nil {
		t.Fatal("expected duplicate rejection")
	}
	var pe *ParseError
	if !errors.As(err, &pe) {
		t.Fatalf("error is not *ParseError: %T", err)
	}
	if !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("unexpected reason: %v", err)
	}
}
