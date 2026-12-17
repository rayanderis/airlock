// Phase 7 benchmark suite: directory traversal throughput and allocations.
// Datasets are synthetic, generated under b.TempDir() via internal/benchkit.
package walk

import (
	"fmt"
	"testing"

	"airlock/internal/benchkit"
)

// BenchmarkFilesScaled measures enumeration of 100 / 1,000 / 10,000 small
// files spread over subdirectories, the Phase 7 dataset policy.
func BenchmarkFilesScaled(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		n := n
		b.Run(fmt.Sprintf("files%d", n), func(b *testing.B) {
			root := b.TempDir()
			if err := benchkit.WriteTree(root, n, 64, n/100); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				got, err := Files(root, nil)
				if err != nil {
					b.Fatal(err)
				}
				if len(got) != n {
					b.Fatalf("Files returned %d paths, want %d", len(got), n)
				}
			}
		})
	}
}

// BenchmarkFilesFiltered measures exclusion-pattern filtering at 10,000 files
// (pattern prunes the 100 files whose base names match file0000*).
func BenchmarkFilesFiltered(b *testing.B) {
	root := b.TempDir()
	if err := benchkit.WriteTree(root, 10000, 64, 100); err != nil {
		b.Fatal(err)
	}
	f, err := NewFilter([]string{"file0000*"})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got, err := Files(root, f)
		if err != nil {
			b.Fatal(err)
		}
		if len(got) != 9900 {
			b.Fatalf("Files returned %d paths, want 9900", len(got))
		}
	}
}
