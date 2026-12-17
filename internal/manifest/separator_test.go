package manifest

import (
	"strings"
	"testing"
)

// TestParseSeparatorWhitespaceSemantics pins the parser's separator-whitespace
// handling (Phase 12 Review Two, finding F-12-06). Manifest input is hostile,
// so extra whitespace between digest and path is resolved deterministically:
//   - exactly two spaces (the coreutils separator) is canonical: everything
//     after the separator is the path, so a filename that legitimately begins
//     with a space — as coreutils sha256sum would emit it — round-trips;
//   - single space or tab: leading whitespace is trimmed (lenient fallback for
//     hand-written manifests, matching TestParseSingleSpaceAndBinaryMarker);
//   - the coreutils binary marker "*" is stripped before path validation.
func TestParseSeparatorWhitespaceSemantics(t *testing.T) {
	d := strings.Repeat("a", 64)
	cases := []struct {
		name     string
		line     string
		wantPath string
	}{
		{"two spaces coreutils canonical", d + "  file.txt", "file.txt"},
		{"single space trims", d + " file.txt", "file.txt"},
		{"tab trims", d + "\tfile.txt", "file.txt"},
		{"binary marker stripped", d + " *file.txt", "file.txt"},
		{"three spaces preserve leading space", d + "   file.txt", " file.txt"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, err := Parse(strings.NewReader(c.line + "\n"))
			if err != nil {
				t.Fatalf("Parse(%q) error: %v", c.line, err)
			}
			if len(m.Entries) != 1 {
				t.Fatalf("entries = %d, want 1", len(m.Entries))
			}
			if got := m.Entries[0].Path; got != c.wantPath {
				t.Errorf("path = %q, want %q", got, c.wantPath)
			}
		})
	}
}
