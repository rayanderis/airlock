package walk

// Phase 3 boundary tests: permission errors, symlink loops, dangling and
// escaping symlinks must be enumerated deterministically and never silently
// skipped. File processing stays confined to the intended root.

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"testing"
)

func p3SkipRoot(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX chmod permission bits")
	}
	if os.Geteuid() == 0 {
		t.Skip("permission boundary tests require a non-root user")
	}
}

// p3Tree builds a synthetic tree under a temp dir from a path->content map
// (keys use forward slashes) and returns the root.
func p3Tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// TestFilesUnreadableSubdirFails pins that an unreadable subdirectory
// surfaces as an error, never as a silently successful enumeration.
func TestFilesUnreadableSubdirFails(t *testing.T) {
	p3SkipRoot(t)
	root := p3Tree(t, map[string]string{"visible/a.txt": "a", "locked/b.txt": "b"})
	locked := filepath.Join(root, "locked")
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	got, err := Files(root, nil)
	if err == nil {
		t.Fatalf("unreadable subdirectory enumerated without error: %q", got)
	}
}

// TestFilesUnreadableRootFails pins that an unreadable root fails loudly.
func TestFilesUnreadableRootFails(t *testing.T) {
	p3SkipRoot(t)
	root := p3Tree(t, map[string]string{"a.txt": "a"})
	t.Cleanup(func() { _ = os.Chmod(root, 0o755) })
	if err := os.Chmod(root, 0o000); err != nil {
		t.Fatal(err)
	}
	if got, err := Files(root, nil); err == nil {
		t.Fatalf("unreadable root enumerated without error: %q", got)
	}
}

func p3SkipNonPosix(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("symlink semantics pinned here are POSIX-specific")
	}
}

// TestFilesSymlinkLoopsEnumerated pins the finalised symlink policy: loops
// (mutual and self-referential) are enumerated as single entries and never
// cause infinite recursion.
func TestFilesSymlinkLoopsEnumerated(t *testing.T) {
	p3SkipNonPosix(t)
	root := t.TempDir()
	if err := os.Symlink("b", filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a", filepath.Join(root, "b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("self", filepath.Join(root, "self")); err != nil {
		t.Fatal(err)
	}
	got, err := Files(root, nil)
	if err != nil {
		t.Fatalf("looping symlinks must be enumerated, not fatal: %v", err)
	}
	want := []string{"a", "b", "self"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Files = %q, want %q", got, want)
	}
}

// TestFilesDanglingAndEscapeSymlinks pins that dangling symlinks, relative
// symlinks escaping the tree, and links to out-of-tree targets are all
// enumerated (and fail loudly later at hash time), never silently dropped.
func TestFilesDanglingAndEscapeSymlinks(t *testing.T) {
	p3SkipNonPosix(t)
	outer := t.TempDir()
	target := filepath.Join(outer, "target.txt")
	if err := os.WriteFile(target, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(outer, "tree")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "nowhere"), filepath.Join(root, "dangle")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../target.txt", filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "outerlink")); err != nil {
		t.Fatal(err)
	}
	got, err := Files(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"dangle", "escape", "outerlink"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Files = %q, want %q", got, want)
	}
}

// TestFilesSymlinkToDirIsSingleEntry pins that a symlink to a directory is
// enumerated as one entry and never traversed (loops cannot recurse).
func TestFilesSymlinkToDirIsSingleEntry(t *testing.T) {
	p3SkipNonPosix(t)
	root := p3Tree(t, map[string]string{"realdir/f.txt": "x"})
	if err := os.Symlink("realdir", filepath.Join(root, "dirlink")); err != nil {
		t.Fatal(err)
	}
	got, err := Files(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"dirlink", "realdir/f.txt"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Files = %q, want %q", got, want)
	}
}

func BenchmarkFiles(b *testing.B) {
	root := b.TempDir()
	for i := 0; i < 200; i++ {
		p := filepath.Join(root, "d"+strconv.Itoa(i%10), "f"+strconv.Itoa(i))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Files(root, nil); err != nil {
			b.Fatal(err)
		}
	}
}
