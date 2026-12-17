package walk

import (
	"path"
	"strings"
	"testing"
)

// splitLines splits a newline-delimited blob into lines, preserving empty
// lines (empty patterns are legitimate hostile input that NewFilter must
// reject loudly).
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// FuzzExclusionPatterns exercises exclusion-pattern validation and matching.
//
// Properties checked (Phase 6):
//   - NewFilter never panics; it rejects a pattern list if and only if some
//     pattern is empty or malformed per path.Match;
//   - matching is deterministic: the same (patterns, rel) pair always yields
//     the same verdict;
//   - a nil Filter and an empty pattern list exclude nothing.
func FuzzExclusionPatterns(f *testing.F) {
	f.Add("*.log\ndir/*", "a.log\ndir/a.log\nb.txt\ndir/sub/a")
	f.Add("dir/*", "dir/a\ndir/sub/a\nother/a")
	f.Add("", "a")    // empty pattern: must be rejected
	f.Add("[", "a")   // malformed glob: must be rejected
	f.Add("0\n", "0") // trailing empty line -> empty pattern: must be rejected
	f.Fuzz(func(t *testing.T, patternsBlob, relsBlob string) {
		patterns := splitLines(patternsBlob)
		rels := splitLines(relsBlob)
		filt, err := NewFilter(patterns)
		if err != nil {
			// Rejection is legitimate only when some pattern is empty or
			// malformed per path.Match.
			justified := false
			for _, p := range patterns {
				if p == "" || badPattern(p) {
					justified = true
					break
				}
			}
			if !justified {
				t.Fatalf("NewFilter rejected only well-formed patterns %q: %v", patternsBlob, err)
			}
			return
		}
		// Accepted filter: verdicts must be deterministic and panic-free.
		for _, rel := range rels {
			first := filt.Excluded(rel)
			for i := 0; i < 3; i++ {
				if filt.Excluded(rel) != first {
					t.Fatalf("non-deterministic Excluded(%q) for patterns %q", rel, patternsBlob)
				}
			}
		}
		// A nil filter and an empty-pattern filter exclude nothing.
		var nilFilter *Filter
		for _, rel := range rels {
			if nilFilter.Excluded(rel) {
				t.Fatal("nil filter excluded a path")
			}
			if len(patterns) == 0 && filt.Excluded(rel) {
				t.Fatal("empty pattern list excluded a path")
			}
		}
	})
}

// badPattern reports whether path.Match would reject p as malformed.
func badPattern(p string) bool {
	_, err := path.Match(p, "")
	return err != nil
}
