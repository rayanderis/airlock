package report

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

const (
	p5AbcSHA256   = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	p5EmptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// p5FailingWriter fails every Write, simulating a broken stdout pipe.
type p5FailingWriter struct{}

func (p5FailingWriter) Write([]byte) (int, error) { return 0, errors.New("simulated write failure") }

// TestPhase5TextAlgorithmLabel pins that an explicit Algorithm is rendered in
// the text report and that an unset Algorithm defaults to sha256 (backwards
// compatibility with manifests that predate the algorithm field).
func TestPhase5TextAlgorithmLabel(t *testing.T) {
	results := []Result{
		{Path: "f512", Status: StatusOK, Algorithm: "sha512", Computed: p5EmptySHA256},
		{Path: "fdef", Status: StatusOK, Computed: p5AbcSHA256},
	}
	var b strings.Builder
	if err := Text(&b, results); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "(sha512:e3b0c44298fc1c14…)") {
		t.Errorf("explicit sha512 label missing from output:\n%s", out)
	}
	if !strings.Contains(out, "(sha256:ba7816bf8f01cfea…)") {
		t.Errorf("default sha256 label missing from output:\n%s", out)
	}
}

// TestPhase5TextWithStatusCoverage pins rendering for unexpected, unknown and
// mismatch/missing statuses: nothing is silently dropped, and the summary lines
// follow the documented contract exactly.
func TestPhase5TextWithStatusCoverage(t *testing.T) {
	results := []Result{
		{Path: "e.txt", Status: Status("weird-status"), Detail: "boom"},
		{Path: "m.txt", Status: StatusMismatch, Expected: "aa", Computed: "bb"},
		{Path: "u.txt", Status: StatusUnexpected, Detail: "not in manifest"},
		{Path: "x.txt", Status: StatusMissing, Detail: "no such file"},
	}
	var b strings.Builder
	if err := TextWith(&b, results, TextOptions{}); err != nil {
		t.Fatal(err)
	}
	want := "ERROR    e.txt (boom)\n" +
		"MISMATCH m.txt\n  expected: sha256:aa\n  computed: sha256:bb\n" +
		"UNEXPECTED u.txt (not in manifest)\n" +
		"MISSING  x.txt (no such file)\n" +
		"0 of 4 artifacts verified\n" +
		"1 unexpected file(s) not in manifest\n" +
		"VERIFICATION FAILED\n"
	if b.String() != want {
		t.Errorf("output =\n%q\nwant:\n%q", b.String(), want)
	}
}

// TestPhase5TextWithQuietGolden pins the quiet-mode output contract exactly.
func TestPhase5TextWithQuietGolden(t *testing.T) {
	results := []Result{
		{Path: "a.txt", Status: StatusOK, Algorithm: "sha256", Computed: p5AbcSHA256},
		{Path: "b.txt", Status: StatusOK, Algorithm: "sha256", Computed: p5EmptySHA256},
	}
	var b strings.Builder
	if err := TextWith(&b, results, TextOptions{Quiet: true}); err != nil {
		t.Fatal(err)
	}
	want := "2 of 2 artifacts verified\nVERIFICATION PASSED\n"
	if b.String() != want {
		t.Errorf("quiet output = %q, want %q", b.String(), want)
	}
}

// TestPhase5TextWithVerboseFullDigests pins that verbose mode shows full
// digests (no truncation ellipsis).
func TestPhase5TextWithVerboseFullDigests(t *testing.T) {
	results := []Result{{Path: "a.txt", Status: StatusOK, Algorithm: "sha256", Computed: p5AbcSHA256}}
	var b strings.Builder
	if err := TextWith(&b, results, TextOptions{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, p5AbcSHA256) {
		t.Errorf("full digest missing from verbose output:\n%s", out)
	}
	if strings.Contains(out, "…") {
		t.Errorf("verbose output must not truncate digests:\n%s", out)
	}
}

// TestPhase5ShortDigestTruncation pins the truncation contract: >16 chars ->
// first 16 + ellipsis; <=16 chars -> verbatim; empty -> empty.
func TestPhase5ShortDigestTruncation(t *testing.T) {
	cases := []struct{ in, want string }{
		{"0123456789abcdef0123456789abcdef", "0123456789abcdef…"},
		{"0123456789abcdef", "0123456789abcdef"},
		{"0123456789abcde", "0123456789abcde"},
		{"", ""},
	}
	for _, c := range cases {
		if got := shortDigest(c.in); got != c.want {
			t.Errorf("shortDigest(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestPhase5WriterErrorsPropagate pins that io errors from the writer surface
// from every renderer instead of being swallowed.
func TestPhase5WriterErrorsPropagate(t *testing.T) {
	results := []Result{{Path: "a", Status: StatusOK}}
	w := p5FailingWriter{}
	if err := Text(w, results); err == nil {
		t.Error("Text: writer error not propagated")
	}
	if err := JSON(w, results); err == nil {
		t.Error("JSON: writer error not propagated")
	}
	if err := TextCompare(w, results); err == nil {
		t.Error("TextCompare: writer error not propagated")
	}
	if err := TextWith(w, results, TextOptions{}); err == nil {
		t.Error("TextWith: writer error not propagated")
	}
}

// TestPhase5ConcurrentRendering pins race-safety: concurrent rendering of the
// same results must produce byte-identical output. Part of the -race gate.
func TestPhase5ConcurrentRendering(t *testing.T) {
	results := []Result{
		{Path: "a.txt", Status: StatusOK, Algorithm: "sha256", Computed: p5AbcSHA256},
		{Path: "m.txt", Status: StatusMismatch, Expected: "aa", Computed: "bb"},
		{Path: "u.txt", Status: StatusUnexpected, Detail: "not in manifest"},
	}
	const goroutines = 8
	texts := make([]string, goroutines)
	compare := make([]string, goroutines)
	errs := make([]error, goroutines)
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			var b1, b2 strings.Builder
			errs[g] = Text(&b1, results)
			if errs[g] == nil {
				errs[g] = TextCompare(&b2, results)
			}
			texts[g] = b1.String()
			compare[g] = b2.String()
		}(g)
	}
	wg.Wait()
	for g := 0; g < goroutines; g++ {
		if errs[g] != nil {
			t.Errorf("goroutine %d: render failed: %v", g, errs[g])
			continue
		}
		if texts[g] != texts[0] {
			t.Errorf("goroutine %d: text output differs from goroutine 0", g)
		}
		if compare[g] != compare[0] {
			t.Errorf("goroutine %d: compare output differs from goroutine 0", g)
		}
	}
}
