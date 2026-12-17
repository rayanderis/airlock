// Phase 7 benchmark suite: cryptographic hashing throughput and allocations.
// Datasets are synthetic and generated under b.TempDir() via internal/benchkit.
// See docs/benchmarks.md for methodology and measured results.
package checksum

import (
	"path/filepath"
	"testing"

	"airlock/internal/benchkit"
)

// hashSizes covers the Phase 7 dataset policy: small files through large files.
var hashSizes = []struct {
	name  string
	bytes int
}{
	{"4KiB", 4 << 10},
	{"64KiB", 64 << 10},
	{"1MiB", 1 << 20},
	{"16MiB", 16 << 20},
	{"64MiB", 64 << 20},
}

// BenchmarkHashFileScaled measures streaming SHA-256 file-hash throughput
// across small (4 KiB) to large (64 MiB) files. ReportAllocs covers the
// "memory allocations" Phase 7 category for the hashing hot path.
func BenchmarkHashFileScaled(b *testing.B) {
	dir := b.TempDir()
	for _, s := range hashSizes {
		s := s
		b.Run(s.name, func(b *testing.B) {
			p := filepath.Join(dir, "blob-"+s.name)
			if err := benchkit.WriteLargeFile(p, s.bytes); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := HashFile(p); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkHashFileSHA512Scaled measures SHA-512 throughput at small and
// large sizes (the 128-hex-character digest path).
func BenchmarkHashFileSHA512Scaled(b *testing.B) {
	sizes := []struct {
		name  string
		bytes int
	}{{"1MiB", 1 << 20}, {"16MiB", 16 << 20}, {"64MiB", 64 << 20}}
	dir := b.TempDir()
	for _, s := range sizes {
		s := s
		b.Run(s.name, func(b *testing.B) {
			p := filepath.Join(dir, "blob512-"+s.name)
			if err := benchkit.WriteLargeFile(p, s.bytes); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := HashFileWith(SHA512, p); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkHashBytesScaled measures in-memory hashing (no file I/O): isolates
// the SHA-256 compression cost from syscall cost.
func BenchmarkHashBytesScaled(b *testing.B) {
	for _, s := range hashSizes {
		s := s
		if s.bytes > 1<<20 {
			continue // in-memory sizes beyond 1 MiB add little signal
		}
		b.Run(s.name, func(b *testing.B) {
			data := make([]byte, s.bytes)
			benchkit.Pattern(data, 7)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = HashBytes(data) // package-level SHA-256 helper
			}
		})
	}
}
