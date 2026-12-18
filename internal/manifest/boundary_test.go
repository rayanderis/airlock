package manifest

// Phase 3 boundary tests: explicit limits, hostile encodings, and the rule
// that errors never silently produce a successful result.

import (
	"bytes"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func bndLine(path string) string {
	return strings.Repeat("a", 64) + "  " + path
}

// TestParseLineLengthLimit pins the scanner cap in Parse: the largest accepted
// line is 1 MiB minus one byte (the terminator must fit in the buffer); one
func TestParseLineLengthLimit(t *testing.T) {
	const maxLine = 1024 * 1024
	// byte more fails loudly with the scanner error.
	pathLen := maxLine - 67 // 64 hex + 2-space separator + terminator headroom
	p := strings.Repeat("a", pathLen)
	m, err := Parse(strings.NewReader(bndLine(p) + "\n"))
	if err != nil {
		t.Fatalf("line at exact 1 MiB limit rejected: %v", err)
	}
	if len(m.Entries) != 1 || m.Entries[0].Path != p {
		t.Fatalf("boundary line not parsed correctly (%d entries)", len(m.Entries))
	}
	over := bndLine(p + "a")
	if len(over) != maxLine {
		t.Fatalf("test bug: boundary line is %d bytes, want %d", len(over), maxLine)
	}
	_, err = Parse(strings.NewReader(over + "\n"))
	if err == nil {
		t.Fatal("oversized line accepted, want explicit error")
	}
	if !strings.Contains(err.Error(), "token too long") {
		t.Errorf("error should name the scanner limit: %v", err)
	}
}

// TestParseEmptyInputsFail covers the rule that an empty or whitespace-only
// manifest never silently produces a successful result.
func TestParseEmptyInputsFail(t *testing.T) {
	cases := []struct{ name, in string }{
		{"empty", ""},
		{"blank lines", "\n\n\n"},
		{"crlf only", "\r\n\r\n"},
	}
	for _, c := range cases {
		_, err := Parse(strings.NewReader(c.in))
		if err == nil {
			t.Errorf("%s: empty manifest accepted, want error", c.name)
			continue
		}
		var pe *ParseError
		if !errorsAsParse(err, &pe) {
			t.Errorf("%s: error is not *ParseError: %v", c.name, err)
		}
	}
}

// TestParseRejectsBOM pins that a UTF-8 BOM is not silently tolerated: the
// digest field then fails hex validation.
func TestParseRejectsBOM(t *testing.T) {
	in := "\xef\xbb\xbf" + bndLine("a.txt") + "\n"
	if _, err := Parse(strings.NewReader(in)); err == nil {
		t.Fatal("BOM-prefixed manifest accepted, want error")
	}
}

// TestParsePreservesInvalidUTF8Paths documents the trust model: paths are
// opaque byte sequences on Unix and invalid UTF-8 must be preserved exactly,
// never rejected or mangled.
func TestParsePreservesInvalidUTF8Paths(t *testing.T) {
	raw := "\xff\xfe\x80path"
	m, err := Parse(strings.NewReader(bndLine(raw) + "\n"))
	if err != nil {
		t.Fatalf("invalid-UTF-8 path rejected: %v", err)
	}
	if len(m.Entries) != 1 || m.Entries[0].Path != raw {
		t.Fatalf("path bytes not preserved: %q", m.Entries[0].Path)
	}
}

// TestParseRejectsControlCharsInPath pins rejection of control characters
// in path fields (including NUL).
func TestParseRejectsControlCharsInPath(t *testing.T) {
	for _, p := range []string{"a\x01b", "a\x7fb", "a\x1bb", "a\x00b"} {
		if _, err := Parse(strings.NewReader(bndLine(p) + "\n")); err == nil {
			t.Errorf("control char path %q accepted, want rejection", p)
		}
	}
}

// TestParseRejectsNonCanonicalPaths pins that traversal and non-canonical
// paths fail loudly, keeping file processing confined to the verification
// directory.
func TestParseRejectsNonCanonicalPaths(t *testing.T) {
	for _, p := range []string{"a/./b", "a//b", "a/../b", "./a", "a/", "a/..", "..", "/../x"} {
		if _, err := Parse(strings.NewReader(bndLine(p) + "\n")); err == nil {
			t.Errorf("non-canonical path %q accepted, want rejection", p)
		}
	}
}

func TestValidateSlashSeparatedPaths(t *testing.T) {
	for _, p := range []string{"sub/deep/leaf.txt", "spaced dir/a file.txt", "/opt/tree/app.bin"} {
		if err := validatePath(p); err != nil {
			t.Errorf("valid manifest path %q rejected: %v", p, err)
		}
	}
	for _, p := range []string{`sub\leaf.txt`, "//server/share/leaf.txt", "sub/../leaf.txt", "."} {
		if err := validatePath(p); err == nil {
			t.Errorf("noncanonical manifest path %q accepted", p)
		}
	}
	if runtime.GOOS == "windows" {
		if err := validatePath("C:/Temp/tree/leaf.txt"); err != nil {
			t.Errorf("absolute drive path rejected: %v", err)
		}
		for _, p := range []string{"C:leaf.txt", "C:/Temp/../leaf.txt", "sub/leaf.txt:stream", "sub/leaf.txt."} {
			if err := validatePath(p); err == nil {
				t.Errorf("unsafe Windows manifest path %q accepted", p)
			}
		}
	}
}

// TestParseDigestLengthBoundaries pins that only 64-hex and 128-hex digests
// are accepted, at both boundaries and just outside them.
func TestParseDigestLengthBoundaries(t *testing.T) {
	for _, n := range []int{0, 1, 63, 65, 127, 129} {
		line := strings.Repeat("a", n) + "  p.txt\n"
		if _, err := Parse(strings.NewReader(line)); err == nil {
			t.Errorf("digest length %d accepted, want rejection", n)
		}
	}
	for _, n := range []int{64, 128} {
		line := strings.Repeat("a", n) + "  p.txt\n"
		if _, err := Parse(strings.NewReader(line)); err != nil {
			t.Errorf("digest length %d rejected: %v", n, err)
		}
	}
}

// TestParseManyEntriesBounded is the resource-exhaustion boundary: 10k
// entries stream through the parser and every entry is accounted for.
func TestParseManyEntriesBounded(t *testing.T) {
	const n = 10000
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(bndLine("dir" + strconv.Itoa(i%100) + "/file" + strconv.Itoa(i) + ".txt"))
		b.WriteByte(10)
	}
	m, err := Parse(strings.NewReader(b.String()))
	if err != nil {
		t.Fatalf("large manifest rejected: %v", err)
	}
	if len(m.Entries) != n {
		t.Fatalf("entries = %d, want %d", len(m.Entries), n)
	}
	sorted := m.Sorted()
	if len(sorted) != n {
		t.Fatalf("sorted entries = %d, want %d", len(sorted), n)
	}
	for i := 1; i < n; i++ {
		if sorted[i-1].Path > sorted[i].Path {
			t.Fatalf("Sorted() not ordered at %d", i)
		}
	}
}

func BenchmarkParse10k(b *testing.B) {
	const n = 10000
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteString(bndLine("dir" + strconv.Itoa(i%100) + "/file" + strconv.Itoa(i) + ".txt"))
		sb.WriteByte(10)
	}
	data := []byte(sb.String())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Parse(bytes.NewReader(data)); err != nil {
			b.Fatal(err)
		}
	}
}
