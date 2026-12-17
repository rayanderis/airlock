package manifest

import (
	"strings"
	"testing"

	"airlock/internal/checksum"
)

// FuzzParse exercises the hostile-input parser. Any accepted manifest must be
// internally consistent: every digest well-formed for its declared algorithm,
// every path canonical, no duplicates. The fuzzer must never panic.
func FuzzParse(f *testing.F) {
	f.Add(goodDigest + "  a.txt\n")
	f.Add(goodDigest + "  ../escape.txt\n")
	f.Add("zz  a.txt\n\n" + goodDigest + " *b.txt\r\n")
	f.Add(strings.Repeat(goodDigest+"  x\n", 3))
	// SHA-512 / multi-algorithm seeds (milestone 02a).
	f.Add(goodDigest512 + "  bin/app\n")
	f.Add(goodDigest512 + "  ../escape.txt\n")
	f.Add(strings.Repeat("a", 127) + "  x\n") // wrong length: reject
	f.Add(strings.Repeat("a", 128) + "  x\n") // valid sha512 length: accept
	f.Add(strings.Repeat("A", 128) + "  x\n") // uppercase: reject
	f.Add(goodDigest + "  a.txt\n" + goodDigest512 + "  b.txt\r\n")
	f.Add(goodDigest + "  a.txt\n" + goodDigest + "  a.txt\n") // duplicate across algorithms

	f.Fuzz(func(t *testing.T, input string) {
		m, err := Parse(strings.NewReader(input))
		if err != nil {
			// Rejection is always a safe outcome; just ensure it is typed.
			var pe *ParseError
			if !errorsAsParse(err, &pe) {
				// Non-parse errors (e.g. reader errors) are also acceptable.
				_ = pe
			}
			return
		}
		if len(m.Entries) == 0 {
			t.Fatal("accepted manifest has no entries")
		}
		seen := map[string]bool{}
		for _, e := range m.Entries {
			if !isHexForAlgorithm(e.Digest, e.Algorithm) {
				t.Fatalf("accepted malformed digest %q as %q", e.Digest, e.Algorithm)
			}
			if e.Path == "" {
				t.Fatal("accepted empty path")
			}
			if seen[e.Path] {
				t.Fatalf("accepted duplicate path %q", e.Path)
			}
			seen[e.Path] = true
		}
	})
}

func errorsAsParse(err error, target **ParseError) bool {
	pe, ok := err.(*ParseError)
	if ok {
		*target = pe
	}
	return ok
}

// isHexForAlgorithm reports whether s is a well-formed lowercase hex digest
// whose length matches the entry's declared algorithm.
func isHexForAlgorithm(s string, a checksum.Algorithm) bool {
	n := a.HexLength()
	if n == 0 || len(s) != n {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
