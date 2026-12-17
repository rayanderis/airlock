package walk

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// buildTree creates a fixture tree from relative slash paths mapped to file
// content. A key ending in "/" creates an empty directory instead.
func buildTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if strings.HasSuffix(rel, "/") {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// fixtureTree returns a deterministic nested tree exercising unicode names,
// spaces, empty files, empty dirs and nesting.
func fixtureTree(t *testing.T) string {
	return buildTree(t, map[string]string{
		"a.txt":                 "abc",
		"b.log":                 "log",
		"sub/c.txt":             "ccc",
		"sub/deep/d.txt":        "",
		"sub/deep/e.bin":        "bin",
		"spaced dir/f file.txt": "abc",
		"日本 file.txt":           "abc",
		"emptydir/":             "",
	})
}

func TestFilesNoFilter(t *testing.T) {
	root := fixtureTree(t)
	got, err := Files(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"a.txt",
		"b.log",
		"spaced dir/f file.txt",
		"sub/c.txt",
		"sub/deep/d.txt",
		"sub/deep/e.bin",
		"日本 file.txt",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Files = %q, want %q", got, want)
	}
	// Sorted order is part of the determinism contract.
	if !sort.StringsAreSorted(got) {
		t.Errorf("Files output not sorted: %q", got)
	}
}

func TestFilesDeterministic(t *testing.T) {
	root := fixtureTree(t)
	first, err := Files(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		again, err := Files(root, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(first, again) {
			t.Fatalf("run %d differs:\n first = %q\n again = %q", i, first, again)
		}
	}
}

func TestFilesEmptyRoot(t *testing.T) {
	root := t.TempDir()
	got, err := Files(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("empty root yielded %q, want no entries", got)
	}
}

func TestFilesMissingRoot(t *testing.T) {
	if _, err := Files(filepath.Join(t.TempDir(), "nonexistent"), nil); err == nil {
		t.Fatal("missing root: expected error")
	}
	file := filepath.Join(t.TempDir(), "plain.txt")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Files(file, nil); err == nil {
		t.Fatal("root is a file: expected error")
	}
}

func TestNewFilterRejectsBadPatterns(t *testing.T) {
	for _, bad := range []string{"", "[", "[]", "[a-", "abc[", "x/["} {
		if _, err := NewFilter([]string{"*.txt", bad}); err == nil {
			t.Errorf("NewFilter(%q): expected error", bad)
		}
	}
	if _, err := NewFilter(nil); err != nil {
		t.Errorf("NewFilter(nil): %v", err)
	}
	if _, err := NewFilter([]string{"*.txt", "sub/*", "[abc]x"}); err != nil {
		t.Errorf("NewFilter(good): %v", err)
	}
}

func TestFilterExcludedBasename(t *testing.T) {
	// A pattern without "/" matches base names anywhere in the tree.
	f, err := NewFilter([]string{"*.txt"})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"a.txt":                 true,
		"sub/c.txt":             true,
		"spaced dir/f file.txt": true,
		"b.log":                 false,
		"日本 file.txt":           true,
	}
	for rel, want := range cases {
		if got := f.Excluded(rel); got != want {
			t.Errorf("Excluded(%q) = %v, want %v", rel, got, want)
		}
	}
}

func TestFilterExcludedPathPattern(t *testing.T) {
	// A pattern with "/" matches the full relative path; "*" does not cross "/".
	f, err := NewFilter([]string{"sub/*"})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"sub/c.txt":      true,
		"sub/deep/d.txt": false, // "*" must not cross "/"
		"sub/deep/e.bin": false,
		"a.txt":          false,
	}
	for rel, want := range cases {
		if got := f.Excluded(rel); got != want {
			t.Errorf("Excluded(%q) = %v, want %v", rel, got, want)
		}
	}
}

func TestFilesBasenameExclusion(t *testing.T) {
	root := fixtureTree(t)
	f, err := NewFilter([]string{"*.txt"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Files(root, f)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"b.log", "sub/deep/e.bin"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Files(*.txt) = %q, want %q", got, want)
	}
}

func TestFilesDirPatternPrunesSubtree(t *testing.T) {
	root := fixtureTree(t)
	f, err := NewFilter([]string{"sub"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Files(root, f)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.txt", "b.log", "spaced dir/f file.txt", "日本 file.txt"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Files(sub) = %q, want %q", got, want)
	}
}

func TestFilesPathPatternExclusion(t *testing.T) {
	root := fixtureTree(t)
	f, err := NewFilter([]string{"sub/deep/*"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Files(root, f)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.txt", "b.log", "spaced dir/f file.txt", "sub/c.txt", "日本 file.txt"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Files(sub/deep/*) = %q, want %q", got, want)
	}
}

func TestFilesSymlinkAndFIFOPolicy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink/FIFO semantics are POSIX-specific here")
	}
	root := fixtureTree(t)
	// Symlink to a file: listed as an entry (content hashed by caller).
	if err := os.Symlink(filepath.Join(root, "a.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	// Symlink to a directory: listed as an entry, NOT followed/descended.
	if err := os.Symlink(filepath.Join(root, "sub"), filepath.Join(root, "linkdir")); err != nil {
		t.Fatal(err)
	}
	got, err := Files(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"a.txt",
		"b.log",
		"link.txt",
		"linkdir",
		"spaced dir/f file.txt",
		"sub/c.txt",
		"sub/deep/d.txt",
		"sub/deep/e.bin",
		"日本 file.txt",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Files = %q, want %q", got, want)
	}
}

func TestFilesRootSymlinkResolved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics are POSIX-specific here")
	}
	real := fixtureTree(t)
	link := filepath.Join(t.TempDir(), "rootlink")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	viaLink, err := Files(link, nil)
	if err != nil {
		t.Fatal(err)
	}
	viaReal, err := Files(real, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(viaLink, viaReal) {
		t.Errorf("symlinked root enumeration differs:\n link = %q\n real = %q", viaLink, viaReal)
	}
}
