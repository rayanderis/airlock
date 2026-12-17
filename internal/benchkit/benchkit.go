// Package benchkit provides deterministic synthetic dataset generation for the
// Airlock Phase 7 benchmark suite (see docs/benchmarks.md).
//
// It is imported only from _test.go files in other packages, so nothing here
// ships in the airlock binary. All datasets are synthetic and generated inside
// Go test temporary directories; the benchmark suite never touches real user
// data and keeps total temporary data well under the 5 GiB policy limit.
package benchkit

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// Pattern fills dst with deterministic pseudorandom bytes (xorshift64 family,
// seeded by seed). The same seed always produces identical bytes, so generated
// datasets are reproducible evidence across runs.
func Pattern(dst []byte, seed uint64) {
	x := seed*6364136223846793005 + 1442695040888963407
	if x == 0 {
		x = 1
	}
	for i := range dst {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		dst[i] = byte(x >> 33)
	}
}

// WriteTree creates n files of size bytes under dir, spread over subdirs
// subdirectories named s000..sNNN. File i lives in s{i%subdirs} and is named
// file%06d.bin; content is deterministic per file index. Directories are
// created 0o755, files 0o644.
func WriteTree(dir string, n, size, subdirs int) error {
	if n <= 0 {
		return nil
	}
	if subdirs < 1 {
		subdirs = 1
	}
	if subdirs > n {
		subdirs = n
	}
	dirs := make([]string, subdirs)
	for s := 0; s < subdirs; s++ {
		dirs[s] = filepath.Join(dir, fmt.Sprintf("s%03d", s))
		if err := os.MkdirAll(dirs[s], 0o755); err != nil {
			return err
		}
	}
	buf := make([]byte, size)
	for i := 0; i < n; i++ {
		Pattern(buf, uint64(i)+1)
		p := filepath.Join(dirs[i%subdirs], fmt.Sprintf("file%06d.bin", i))
		if err := os.WriteFile(p, buf, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// WriteLargeFile writes a single file of size deterministic bytes at path.
func WriteLargeFile(path string, size int) error {
	buf := make([]byte, size)
	Pattern(buf, 0xA110C4)
	return os.WriteFile(path, buf, 0o644)
}

// SyntheticDigest returns a deterministic, well-formed lowercase hex digest of
// hexLen characters for index i. It is valid for parser plumbing (length and
// charset checks) but is NOT a real cryptographic digest of any content.
func SyntheticDigest(i, hexLen int) string {
	return fmt.Sprintf("%0"+strconv.Itoa(hexLen)+"x", i)
}

// ManifestLines returns n deterministic manifest lines "<digest>  <path>" whose
// paths (sNNN/fileNNNNNN.bin) mirror the WriteTree layout with the same
// subdirectory count.
func ManifestLines(n, hexLen, subdirs int) []string {
	if subdirs < 1 {
		subdirs = 1
	}
	lines := make([]string, n)
	for i := 0; i < n; i++ {
		lines[i] = SyntheticDigest(i, hexLen) + "  " +
			fmt.Sprintf("s%03d/file%06d.bin", i%subdirs, i)
	}
	return lines
}
