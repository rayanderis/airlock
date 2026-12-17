package report

// Unit tests for the compare rendering contract (Phase 4): deterministic
// ordering, summary counts, verdict line, and surfacing of unknown statuses.

import (
	"strings"
	"testing"
)

func TestTextCompareEmptyIsPass(t *testing.T) {
	var b strings.Builder
	if err := TextCompare(&b, nil); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "0 difference(s): 0 added, 0 removed, 0 changed") {
		t.Errorf("summary line wrong: %q", out)
	}
	if !strings.HasSuffix(out, "COMPARISON PASSED\n") {
		t.Errorf("missing PASSED verdict: %q", out)
	}
}

func TestTextCompareCountsAndVerdict(t *testing.T) {
	results := []Result{
		{Path: "z.txt", Status: StatusChanged, Expected: "aa", Computed: "bb", Detail: "digest differs"},
		{Path: "a.txt", Status: StatusAdded, Detail: "present in current only"},
		{Path: "m.txt", Status: StatusRemoved, Detail: "present in baseline only"},
	}
	var b strings.Builder
	if err := TextCompare(&b, results); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "3 difference(s): 1 added, 1 removed, 1 changed") {
		t.Errorf("summary line wrong: %q", out)
	}
	if !strings.HasSuffix(out, "COMPARISON FAILED\n") {
		t.Errorf("missing FAILED verdict: %q", out)
	}
	// Deterministic ordering: sorted by path regardless of input order.
	ia := strings.Index(out, "a.txt")
	im := strings.Index(out, "m.txt")
	iz := strings.Index(out, "z.txt")
	if !(ia < im && im < iz) {
		t.Errorf("results not sorted by path: %q", out)
	}
	// CHANGED entries show both digests.
	if !strings.Contains(out, "baseline: aa") || !strings.Contains(out, "current:  bb") {
		t.Errorf("changed entry missing digests: %q", out)
	}
}

func TestTextCompareSurfacesUnknownStatus(t *testing.T) {
	var b strings.Builder
	if err := TextCompare(&b, []Result{{Path: "x", Status: Status("weird"), Detail: "d"}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "ERROR") {
		t.Errorf("unknown status silently dropped: %q", b.String())
	}
}

func TestTextCompareInputNotMutated(t *testing.T) {
	results := []Result{
		{Path: "z.txt", Status: StatusAdded},
		{Path: "a.txt", Status: StatusRemoved},
	}
	original := append([]Result(nil), results...)
	var b strings.Builder
	if err := TextCompare(&b, results); err != nil {
		t.Fatal(err)
	}
	for i := range results {
		if results[i] != original[i] {
			t.Fatalf("TextCompare mutated its input at %d", i)
		}
	}
}
