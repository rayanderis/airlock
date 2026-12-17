// Phase 7 benchmark suite: report serialization throughput and allocations.
// Synthetic result sets follow the Phase 7 dataset policy (100 / 1,000 /
// 10,000 files).
package report

import (
	"fmt"
	"io"
	"strings"
	"testing"
)

func benchResults(n int) []Result {
	out := make([]Result, n)
	for i := range out {
		r := Result{
			Path:      fmt.Sprintf("s%03d/file%06d.bin", i%100, i),
			Status:    StatusOK,
			Algorithm: "sha256",
			Expected:  strings.Repeat("ab", 32),
			Computed:  strings.Repeat("ab", 32),
		}
		if i%1000 == 999 { // every 1000th entry a mismatch, like real runs
			r.Status = StatusMismatch
			r.Computed = strings.Repeat("cd", 32)
		}
		out[i] = r
	}
	return out
}

// BenchmarkJSONScaled measures JSON report serialization (wrapper object,
// two-space indent) for 100 / 1,000 / 10,000 results.
func BenchmarkJSONScaled(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		n := n
		b.Run(fmt.Sprintf("results%d", n), func(b *testing.B) {
			results := benchResults(n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := JSON(io.Discard, results); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkTextScaled measures human-readable text report rendering.
func BenchmarkTextScaled(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		n := n
		b.Run(fmt.Sprintf("results%d", n), func(b *testing.B) {
			results := benchResults(n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := Text(io.Discard, results); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
