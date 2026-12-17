package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func sampleResults() []Result {
	return []Result{
		{Path: "z.txt", Status: StatusOK, Expected: "aa", Computed: "aa"},
		{Path: "a.txt", Status: StatusMismatch, Expected: "bb", Computed: "cc"},
		{Path: "m.txt", Status: StatusMissing, Detail: "no such file"},
	}
}

func TestAllOK(t *testing.T) {
	if AllOK(nil) {
		t.Error("empty result set must never be considered successful")
	}
	if !AllOK([]Result{{Path: "a", Status: StatusOK}, {Path: "b", Status: StatusOK}}) {
		t.Error("all-ok set rejected")
	}
	if AllOK(sampleResults()) {
		t.Error("set containing mismatch/missing reported as OK")
	}
}

func TestJSONDeterministicAndSorted(t *testing.T) {
	var b1, b2 bytes.Buffer
	if err := JSON(&b1, sampleResults()); err != nil {
		t.Fatal(err)
	}
	if err := JSON(&b2, sampleResults()); err != nil {
		t.Fatal(err)
	}
	if b1.String() != b2.String() {
		t.Error("JSON output not deterministic")
	}
	out := b1.String()
	idxA := strings.Index(out, `"a.txt"`)
	idxM := strings.Index(out, `"m.txt"`)
	idxZ := strings.Index(out, `"z.txt"`)
	if !(idxA >= 0 && idxA < idxM && idxM < idxZ) {
		t.Errorf("results not sorted by path: a=%d m=%d z=%d", idxA, idxM, idxZ)
	}
	var doc struct {
		Tool    string   `json:"tool"`
		Version string   `json:"version"`
		Results []Result `json:"results"`
	}
	if err := json.Unmarshal(b1.Bytes(), &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if doc.Tool != "airlock" || len(doc.Results) != 3 {
		t.Errorf("unexpected envelope: %+v", doc)
	}
}

func TestTextReport(t *testing.T) {
	var b bytes.Buffer
	if err := Text(&b, sampleResults()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"MISMATCH a.txt", "MISSING  m.txt", "OK       z.txt", "1 of 3 artifacts verified", "VERIFICATION FAILED"} {
		if !strings.Contains(out, want) {
			t.Errorf("text report missing %q:\n%s", want, out)
		}
	}
}

func TestTextReportAllOK(t *testing.T) {
	var b bytes.Buffer
	if err := Text(&b, []Result{{Path: "a", Status: StatusOK, Computed: "deadbeef"}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "VERIFICATION PASSED") {
		t.Errorf("expected PASSED:\n%s", b.String())
	}
}
