package manifest

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Digests pinned as literals so tests compare against fixed known values,
// never against the code under test.
const (
	p5AbcSHA256   = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	p5EmptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// TestPhase5ParseFileRoundTrip pins the ParseFile success path (open -> parse
// -> entries) and that ParseFile agrees byte-for-byte with Parse on identical
// input. Until now only the failure mode of ParseFile was tested.
func TestPhase5ParseFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "SHA256SUMS")
	content := p5AbcSHA256 + "  a.txt\n" + p5EmptySHA256 + "  b.txt\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := ParseFile(p)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if len(m.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(m.Entries))
	}
	if m.Entries[0].Path != "a.txt" || m.Entries[0].Digest != p5AbcSHA256 {
		t.Errorf("entry 0 = %+v, want a.txt/%s", m.Entries[0], p5AbcSHA256)
	}
	if m.Entries[1].Path != "b.txt" || m.Entries[1].Digest != p5EmptySHA256 {
		t.Errorf("entry 1 = %+v, want b.txt/%s", m.Entries[1], p5EmptySHA256)
	}
	m2, err := Parse(strings.NewReader(content))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(m2.Entries) != len(m.Entries) {
		t.Fatalf("Parse entries = %d, ParseFile entries = %d", len(m2.Entries), len(m.Entries))
	}
	for i := range m.Entries {
		if m.Entries[i] != m2.Entries[i] {
			t.Errorf("entry %d differs: ParseFile %+v vs Parse %+v", i, m.Entries[i], m2.Entries[i])
		}
	}
}

// TestPhase5ParseErrorEmptyFallback pins the defensive fallback message for a
// ParseError carrying no aggregated errors. Parse itself never produces one,
// but the contract must survive refactors.
func TestPhase5ParseErrorEmptyFallback(t *testing.T) {
	pe := &ParseError{}
	if got := pe.Error(); got != "manifest: parse failed" {
		t.Errorf("Error() = %q, want %q", got, "manifest: parse failed")
	}
}

// TestPhase5ValidatePathEmpty pins the defensive empty-path guard. Parse
// rejects empty paths earlier (parseLine), so the guard is only reachable
// directly; pin it so refactors cannot silently drop it.
func TestPhase5ValidatePathEmpty(t *testing.T) {
	err := validatePath("")
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("validatePath(\"\") = %v, want error mentioning empty", err)
	}
}

// TestPhase5ParseMissingPathLine pins rejection of a digest-only line (no
// path field): hostile or truncated manifests must fail loudly, never be
// partially accepted.
func TestPhase5ParseMissingPathLine(t *testing.T) {
	_, err := Parse(strings.NewReader(p5AbcSHA256 + "\n"))
	if err == nil {
		t.Fatal("Parse(digest-only line) unexpectedly succeeded")
	}
	if !strings.Contains(err.Error(), "missing path") {
		t.Errorf("error = %v, want it to mention missing path", err)
	}
}

// TestPhase5ParseRejectsDuplicateConflictingDigests pins phase-2 behavior at
// the unit level: the same path listed twice with conflicting digests is a
// hard error, never last-write-wins.
func TestPhase5ParseRejectsDuplicateConflictingDigests(t *testing.T) {
	input := p5AbcSHA256 + "  dup.txt\n" + p5EmptySHA256 + "  dup.txt\n"
	_, err := Parse(strings.NewReader(input))
	if err == nil {
		t.Fatal("Parse accepted duplicate path with conflicting digests")
	}
	if !strings.Contains(err.Error(), "duplicate path") {
		t.Errorf("error = %v, want it to mention duplicate path", err)
	}
}

// TestPhase5ConcurrentParse pins race-safety: parsing the same manifest from
// many goroutines must yield identical results. Part of the -race gate.
func TestPhase5ConcurrentParse(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 64; i++ {
		sb.WriteString(p5AbcSHA256)
		sb.WriteString("  file")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString(".txt\n")
	}
	input := sb.String()
	want, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}

	const goroutines = 8
	results := make([]*Manifest, goroutines)
	errs := make([]error, goroutines)
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			results[g], errs[g] = Parse(strings.NewReader(input))
		}(g)
	}
	wg.Wait()
	for g := 0; g < goroutines; g++ {
		if errs[g] != nil {
			t.Errorf("goroutine %d: Parse failed: %v", g, errs[g])
			continue
		}
		m := results[g]
		if len(m.Entries) != len(want.Entries) {
			t.Errorf("goroutine %d: entries = %d, want %d", g, len(m.Entries), len(want.Entries))
			continue
		}
		for i := range want.Entries {
			if m.Entries[i] != want.Entries[i] {
				t.Errorf("goroutine %d: entry %d differs: %+v vs %+v", g, i, m.Entries[i], want.Entries[i])
				break
			}
		}
	}
}
