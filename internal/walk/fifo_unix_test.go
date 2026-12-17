//go:build unix

package walk

import (
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

// TestFilesFIFOSkipped pins the documented policy: FIFOs are not enumerated
// (opening one can block the process), while regular files still are.
func TestFilesFIFOSkipped(t *testing.T) {
	root := buildTree(t, map[string]string{"a.txt": "abc"})
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Files(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.txt"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Files = %q, want %q (FIFO must be skipped)", got, want)
	}
	// Sanity: the FIFO really exists on disk (test is not vacuous).
	if _, err := os.Lstat(filepath.Join(root, "pipe")); err != nil {
		t.Fatalf("fifo fixture missing: %v", err)
	}
}
