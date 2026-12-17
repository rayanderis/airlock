// Phase 7 benchmark suite: manifest parsing throughput and allocations.
// Datasets are synthetic, generated under b.TempDir() via internal/benchkit.
package manifest

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"airlock/internal/benchkit"
)

// BenchmarkParseScaled measures parsing of 100 / 1,000 / 10,000-line
// SHA-256 manifests (the Phase 7 dataset policy).
func BenchmarkParseScaled(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		n := n
		b.Run(fmt.Sprintf("lines%d", n), func(b *testing.B) {
			data := []byte(strings.Join(benchkit.ManifestLines(n, 64, n/100), "\n") + "\n")
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				m, err := Parse(bytes.NewReader(data))
				if err != nil {
					b.Fatal(err)
				}
				if len(m.Entries) != n {
					b.Fatalf("Parse returned %d entries, want %d", len(m.Entries), n)
				}
			}
		})
	}
}

// BenchmarkParseSHA512 measures parsing of a 10,000-line SHA-512 manifest
// (128-hex-character digests: longer strings, same line structure).
func BenchmarkParseSHA512(b *testing.B) {
	data := []byte(strings.Join(benchkit.ManifestLines(10000, 128, 100), "\n") + "\n")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m, err := Parse(bytes.NewReader(data))
		if err != nil {
			b.Fatal(err)
		}
		if len(m.Entries) != 10000 {
			b.Fatalf("Parse returned %d entries, want 10000", len(m.Entries))
		}
	}
}

// BenchmarkSorted measures sorting 10,000 parsed entries by path.
func BenchmarkSorted(b *testing.B) {
	data := []byte(strings.Join(benchkit.ManifestLines(10000, 64, 100), "\n") + "\n")
	m, err := Parse(bytes.NewReader(data))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.Sorted()
	}
}
