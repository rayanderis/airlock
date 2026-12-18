package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"airlock/internal/benchkit"
)

// Phase 7 performance-engineering regression pins: the bounded-parallel
// hashing path (-jobs) must be behaviourally identical to the sequential
// default. Correctness first: identical output, identical exit codes,
// every failure still reported.

var errTest = errors.New("phase7 test error")

func p7SkipRoot(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX chmod permission bits")
	}
	if os.Geteuid() == 0 {
		t.Skip("permission boundary tests require a non-root user")
	}
}

// TestPhase7ChecksumJobsParallelDeterministic pins that hashing a generated
// tree with 8 workers yields a byte-identical manifest to the sequential run.
func TestPhase7ChecksumJobsParallelDeterministic(t *testing.T) {
	dir := t.TempDir()
	if err := benchkit.WriteTree(dir, 300, 4096, 4); err != nil {
		t.Fatal(err)
	}
	var seq, par string
	for _, jobs := range []string{"1", "8"} {
		out := filepath.Join(t.TempDir(), "manifest.txt")
		code, _, stderr := runCLI(t, "checksum", "-dir", dir, "-jobs", jobs, "-out", out)
		if code != 0 {
			t.Fatalf("jobs=%s: exit = %d, want 0 (stderr: %s)", jobs, code, stderr)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if jobs == "1" {
			seq = string(data)
		} else {
			par = string(data)
		}
	}
	if seq != par {
		t.Errorf("parallel manifest differs from sequential:\nseq len=%d par len=%d", len(seq), len(par))
	}
	if strings.Count(seq, "\n") < 300 {
		t.Errorf("manifest too short: %d lines", strings.Count(seq, "\n"))
	}
}

// TestPhase7VerifyJobsParallelDeterministic pins that verifying a manifest
// with 8 workers produces the same report (and exit code) as sequential.
func TestPhase7VerifyJobsParallelDeterministic(t *testing.T) {
	dir := t.TempDir()
	if err := benchkit.WriteTree(dir, 300, 4096, 4); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(t.TempDir(), "manifest.txt")
	code, _, stderr := runCLI(t, "checksum", "-dir", dir, "-out", manifest)
	if code != 0 {
		t.Fatalf("checksum exit = %d (stderr: %s)", code, stderr)
	}
	var seq, par string
	for _, jobs := range []string{"1", "8"} {
		code, out, stderr := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-format", "json", "-jobs", jobs)
		if code != 0 {
			t.Fatalf("jobs=%s: exit = %d, want 0 (stderr: %s)", jobs, code, stderr)
		}
		if jobs == "1" {
			seq = out
		} else {
			par = out
		}
	}
	if seq != par {
		t.Errorf("parallel verify report differs from sequential (len %d vs %d)", len(seq), len(par))
	}
}

// TestPhase7JobsZeroIsUsageError pins the exit-2 contract for invalid -jobs.
func TestPhase7JobsZeroIsUsageError(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("a"))
	for _, args := range [][]string{
		{"checksum", "-dir", dir, "-jobs", "0"},
		{"checksum", "-jobs", "-1", filepath.Join(dir, "a.txt")},
	} {
		code, _, stderr := runCLI(t, args...)
		if code != 2 {
			t.Errorf("%v: exit = %d, want 2", args, code)
		}
		if !strings.Contains(stderr, "-jobs") {
			t.Errorf("%v: stderr should mention -jobs: %s", args, stderr)
		}
	}
	manifest := filepath.Join(t.TempDir(), "m.txt")
	writeFile(t, manifest, []byte(abcDigest+"  "+filepath.Join(dir, "a.txt")+"\n"))
	for _, jobs := range []string{"0", "-3"} {
		code, _, stderr := runCLI(t, "verify", "-manifest", manifest, "-root", dir, "-jobs", jobs)
		if code != 2 {
			t.Errorf("verify -jobs %s: exit = %d, want 2", jobs, code)
		}
		if !strings.Contains(stderr, "-jobs") {
			t.Errorf("verify -jobs %s: stderr should mention -jobs: %s", jobs, stderr)
		}
	}
}

// TestPhase7ParallelUnreadableFileFails pins that a parallel run still
// fails loudly (exit 1) and names the unreadable file, exactly like the
// sequential contract.
func TestPhase7ParallelUnreadableFileFails(t *testing.T) {
	p7SkipRoot(t)
	dir := t.TempDir()
	if err := benchkit.WriteTree(dir, 64, 1024, 2); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(dir, "unreadable.bin")
	writeFile(t, victim, []byte("secret"))
	if err := os.Chmod(victim, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(victim, 0o644)
	code, _, stderr := runCLI(t, "checksum", "-dir", dir, "-jobs", "8")
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (failed run must never silently succeed)", code)
	}
	if !strings.Contains(stderr, "unreadable.bin") {
		t.Errorf("stderr should name the unreadable file: %s", stderr)
	}
}

// TestPhase7MapFilesUnit pins the worker-pool contract directly: every
// index processed exactly once, errors collected in index order, bounded
// concurrency actually bounded.
func TestPhase7MapFilesUnit(t *testing.T) {
	const n = 1000
	var calls int64
	var maxParallel int64
	var live int64
	errs := mapFiles(n, 8, func(i int) error {
		atomic.AddInt64(&calls, 1)
		cur := atomic.AddInt64(&live, 1)
		for {
			old := atomic.LoadInt64(&maxParallel)
			if cur <= old || atomic.CompareAndSwapInt64(&maxParallel, old, cur) {
				break
			}
		}
		atomic.AddInt64(&live, -1)
		if i%7 == 0 {
			return errWalk{errTest}
		}
		return nil
	})
	if calls != n {
		t.Errorf("calls = %d, want %d (every index exactly once)", calls, n)
	}
	if maxParallel > 8 {
		t.Errorf("max parallelism = %d, want <= 8", maxParallel)
	}
	gotErrs := 0
	for i, err := range errs {
		if err != nil {
			gotErrs++
			if i%7 != 0 {
				t.Errorf("unexpected error at index %d", i)
			}
		} else if i%7 == 0 {
			t.Errorf("missing error at index %d", i)
		}
	}
	want := (n-1)/7 + 1 // indices 0,7,14,... < n
	if gotErrs != want {
		t.Errorf("error count = %d, want %d", gotErrs, want)
	}
	// Sequential path (jobs<=1) must also process every index.
	errs = mapFiles(n, 1, func(i int) error { return nil })
	for i, err := range errs {
		if err != nil {
			t.Fatalf("sequential mapFiles: unexpected error at %d: %v", i, err)
		}
	}
}
