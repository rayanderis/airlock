// Phase 7 benchmark suite: end-to-end CLI workloads (manifest generation,
// verification throughput, sequential vs bounded-parallel processing).
// Datasets are synthetic, generated under b.TempDir() via internal/benchkit.
// See docs/benchmarks.md for methodology and measured results.
package main

import (
	"fmt"
	"path/filepath"
	"testing"

	"airlock/internal/benchkit"
)

// benchTreeDir builds a synthetic tree of n files of size bytes spread over
// n/100 subdirectories (the Phase 7 dataset policy) under a temp dir.
func benchTreeDir(b *testing.B, n, size int) string {
	b.Helper()
	dir := b.TempDir()
	if err := benchkit.WriteTree(dir, n, size, n/100); err != nil {
		b.Fatal(err)
	}
	return dir
}

// BenchmarkChecksumDirScaled measures manifest generation end-to-end:
// walk + hash + sort + dedupe + stdout, for 100 / 1,000 / 10,000 files.
func BenchmarkChecksumDirScaled(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		n := n
		b.Run(fmt.Sprintf("files%d", n), func(b *testing.B) {
			dir := benchTreeDir(b, n, 4096)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if code, _ := run([]string{"checksum", "-dir", dir}, discardWriter{}, discardWriter{}); code != 0 {
					b.Fatalf("exit %d", code)
				}
			}
		})
	}
}

// BenchmarkChecksumDirOut measures manifest generation with -out, adding the
// atomic temp-file + rename write path at 10,000 files.
func BenchmarkChecksumDirOut(b *testing.B) {
	dir := benchTreeDir(b, 10000, 4096)
	out := filepath.Join(b.TempDir(), "manifest.txt")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if code, _ := run([]string{"checksum", "-dir", dir, "-out", out}, discardWriter{}, discardWriter{}); code != 0 {
			b.Fatalf("exit %d", code)
		}
	}
}

// BenchmarkChecksumSHA512Dir measures manifest generation with SHA-512 at
// 10,000 files (128-hex-character digests).
func BenchmarkChecksumSHA512Dir(b *testing.B) {
	dir := benchTreeDir(b, 10000, 4096)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		args := []string{"checksum", "-dir", dir, "-algo", "sha512"}
		if code, _ := run(args, discardWriter{}, discardWriter{}); code != 0 {
			b.Fatalf("exit %d", code)
		}
	}
}

// BenchmarkVerifyScaled measures verification throughput (open + hash +
// compare per manifest entry) for 100 / 1,000 / 10,000 files, text format.
func BenchmarkVerifyScaled(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		n := n
		b.Run(fmt.Sprintf("files%d", n), func(b *testing.B) {
			dir := benchTreeDir(b, n, 4096)
			manifest := filepath.Join(b.TempDir(), "manifest.txt")
			args := []string{"checksum", "-dir", dir, "-out", manifest}
			if code, _ := run(args, discardWriter{}, discardWriter{}); code != 0 {
				b.Fatalf("checksum exit %d", code)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				vargs := []string{"verify", "-manifest", manifest, "-root", dir, "-quiet"}
				if code, _ := run(vargs, discardWriter{}, discardWriter{}); code != 0 {
					b.Fatalf("verify exit %d", code)
				}
			}
		})
	}
}

// BenchmarkVerifyJSON measures verification with JSON report output at
// 10,000 files (serialization is part of the workload).
func BenchmarkVerifyJSON(b *testing.B) {
	dir := benchTreeDir(b, 10000, 4096)
	manifest := filepath.Join(b.TempDir(), "manifest.txt")
	if code, _ := run([]string{"checksum", "-dir", dir, "-out", manifest}, discardWriter{}, discardWriter{}); code != 0 {
		b.Fatalf("checksum exit %d", code)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		vargs := []string{"verify", "-manifest", manifest, "-root", dir, "-quiet", "-format", "json"}
		if code, _ := run(vargs, discardWriter{}, discardWriter{}); code != 0 {
			b.Fatalf("verify exit %d", code)
		}
	}
}

// BenchmarkVerifyStrict measures strict verification at 10,000 files: the
// extra recursive tree scan and known-path map add traversal cost.
func BenchmarkVerifyStrict(b *testing.B) {
	dir := benchTreeDir(b, 10000, 4096)
	manifest := filepath.Join(b.TempDir(), "manifest.txt")
	if code, _ := run([]string{"checksum", "-dir", dir, "-out", manifest}, discardWriter{}, discardWriter{}); code != 0 {
		b.Fatalf("checksum exit %d", code)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		vargs := []string{"verify", "-manifest", manifest, "-root", dir, "-quiet", "-strict"}
		if code, _ := run(vargs, discardWriter{}, discardWriter{}); code != 0 {
			b.Fatalf("verify exit %d", code)
		}
	}
}

// BenchmarkChecksumDirJobs measures bounded-parallel hashing (-jobs) on
// end-to-end manifest generation for 10,000 files: jobs1 is the sequential
// baseline, jobs2/jobs4 show the scaling achieved on the 4-CPU dev VM.
func BenchmarkChecksumDirJobs(b *testing.B) {
	for _, jobs := range []int{1, 2, 4} {
		jobs := jobs
		b.Run(fmt.Sprintf("jobs%d", jobs), func(b *testing.B) {
			dir := benchTreeDir(b, 10000, 4096)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				args := []string{"checksum", "-dir", dir, "-jobs", fmt.Sprint(jobs)}
				if code, _ := run(args, discardWriter{}, discardWriter{}); code != 0 {
					b.Fatalf("exit %d", code)
				}
			}
		})
	}
}

// BenchmarkVerifyJobs measures bounded-parallel verification (-jobs) against a
// 10,000-file manifest, text format, quiet mode.
func BenchmarkVerifyJobs(b *testing.B) {
	for _, jobs := range []int{1, 2, 4} {
		jobs := jobs
		b.Run(fmt.Sprintf("jobs%d", jobs), func(b *testing.B) {
			dir := benchTreeDir(b, 10000, 4096)
			manifest := filepath.Join(b.TempDir(), "manifest.txt")
			if code, _ := run([]string{"checksum", "-dir", dir, "-out", manifest}, discardWriter{}, discardWriter{}); code != 0 {
				b.Fatalf("checksum exit %d", code)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				vargs := []string{"verify", "-manifest", manifest, "-root", dir, "-quiet", "-jobs", fmt.Sprint(jobs)}
				if code, _ := run(vargs, discardWriter{}, discardWriter{}); code != 0 {
					b.Fatalf("verify exit %d", code)
				}
			}
		})
	}
}
