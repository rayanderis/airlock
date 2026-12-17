package walk

import (
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

// TestPhase5FilesEmptyRootStringUsesCwd pins that Files("") defaults to the
// working directory and agrees with Files("."). os.Chdir is process-wide;
// walk tests in this module run sequentially (no t.Parallel anywhere in the
// airlock module), and the cwd is always restored.
func TestPhase5FilesEmptyRootStringUsesCwd(t *testing.T) {
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chdir(orig); err != nil {
			t.Errorf("restore cwd: %v", err)
		}
	}()

	gotEmpty, err := Files("", nil)
	if err != nil {
		t.Fatalf("Files(\"\"): %v", err)
	}
	gotDot, err := Files(".", nil)
	if err != nil {
		t.Fatalf("Files(\".\"): %v", err)
	}
	want := []string{"a.txt", "b.txt"}
	if !reflect.DeepEqual(gotEmpty, want) {
		t.Errorf("Files(\"\") = %q, want %q", gotEmpty, want)
	}
	if !reflect.DeepEqual(gotDot, want) {
		t.Errorf("Files(\".\") = %q, want %q", gotDot, want)
	}
}

// TestPhase5ConcurrentFiles pins race-safety: concurrent enumeration of the
// same tree must yield identical, deterministic results. Part of the -race
// gate.
func TestPhase5ConcurrentFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.txt", "b.log", "sub/c.txt", "sub/deep/d.dat"} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const goroutines = 8
	results := make([][]string, goroutines)
	errs := make([]error, goroutines)
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			results[g], errs[g] = Files(dir, nil)
		}(g)
	}
	wg.Wait()
	for g := 0; g < goroutines; g++ {
		if errs[g] != nil {
			t.Errorf("goroutine %d: Files failed: %v", g, errs[g])
			continue
		}
		if !reflect.DeepEqual(results[g], results[0]) {
			t.Errorf("goroutine %d: enumeration differs from goroutine 0:\n got %q\nwant %q", g, results[g], results[0])
		}
	}
}
