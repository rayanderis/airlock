// Package walk provides deterministic recursive enumeration of a directory
// tree with configurable exclusion filters.
//
// It backs two Phase 2 features:
//
//   - recursive manifest generation (airlock checksum -dir)
//   - unexpected-file detection (airlock verify -strict)
//
// Documented semantics:
//
//   - Returned paths are relative to the walk root, slash-separated and
//     cleaned, so generated manifests are portable and deterministic.
//   - Only regular files and symlinks are enumerated. FIFOs, sockets and
//     device files are skipped deliberately: opening them can block or cause
//     side effects, and they are not integrity-verifiable content. Symlinked
//     directories are NOT followed (filepath.WalkDir uses lstat semantics):
//     a symlink to a directory appears as a file entry and hashing it fails
//     explicitly rather than being silently skipped. Symlink policy (finalised in
//     Phase 3): directory symlinks are never traversed during enumeration, so loops
//     cannot cause infinite recursion; dangling symlinks and symlink loops are
//     enumerated and fail explicitly when hashed; a symlink to a regular file is
//     hashed by following it to the target content, matching coreutils sha256sum(1).
//   - Results are sorted lexicographically by relative path: two runs over
//     an unchanged tree produce byte-identical output.
//   - Exclusion patterns: a pattern without "/" matches the base name of any
//     entry; a matching directory prunes its entire subtree. A pattern with
//     "/" is matched against the full slash-separated relative path using
//     path.Match semantics ('*' never crosses "/"); a matching directory
//     prunes its subtree as well. Empty and malformed
//     patterns are rejected by NewFilter so bad configuration fails loudly
//     instead of silently matching nothing.
package walk

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Filter decides whether a tree entry is excluded from enumeration.
type Filter struct {
	patterns []string
}

// NewFilter validates exclusion patterns and returns a Filter. It rejects
// empty patterns and malformed globs (path.ErrBadPattern) explicitly.
// With no patterns the filter excludes nothing.
func NewFilter(patterns []string) (*Filter, error) {
	if len(patterns) == 0 {
		return &Filter{}, nil
	}
	f := &Filter{patterns: make([]string, 0, len(patterns))}
	for _, p := range patterns {
		if p == "" {
			return nil, errors.New("walk: empty exclusion pattern")
		}
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("walk: invalid exclusion pattern %q: %w", p, err)
		}
		f.patterns = append(f.patterns, p)
	}
	return f, nil
}

// Excluded reports whether the tree entry at slash-separated relative path
// rel is excluded by the filter. A nil *Filter excludes nothing.
//
// Matching rules: a pattern containing no "/" matches the base name of any
// entry; a pattern containing "/" matches the full relative path (path.Match
// semantics, where "*" does not cross "/").
func (f *Filter) Excluded(rel string) bool {
	if f == nil || len(f.patterns) == 0 {
		return false
	}
	base := rel
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		base = rel[i+1:]
	}
	for _, p := range f.patterns {
		name := rel
		if !strings.Contains(p, "/") {
			name = base
		}
		if ok, err := path.Match(p, name); err == nil && ok {
			return true
		}
	}
	return false
}

// Files returns the sorted list of slash-separated relative paths of all
// enumerable entries (regular files and symlinks) under root. root must be a
// directory; a symlink to a directory is resolved. Any I/O or enumeration
// error is returned explicitly: enumeration never silently skips unreadable
// parts of the tree.
func Files(root string, f *Filter) ([]string, error) {
	if root == "" {
		root = "."
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("walk: %w", err)
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("walk: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("walk: %s: not a directory", root)
	}

	var out []string
	err = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(resolved, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil // the root itself is not an entry
		}
		if d.IsDir() {
			if f.Excluded(rel) {
				return fs.SkipDir
			}
			return nil
		}
		// Keep regular files and symlinks only; skip FIFOs, sockets and
		// device files (opening them can block or cause side effects).
		kind := d.Type()
		if kind&fs.ModeType == 0 || kind&fs.ModeSymlink != 0 {
			if f.Excluded(rel) {
				return nil
			}
			out = append(out, rel)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk: %w", err)
	}
	sort.Strings(out)
	return out, nil
}
