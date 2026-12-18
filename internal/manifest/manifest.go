// Package manifest parses and validates checksum manifest files.
//
// Manifest format (one entry per line, coreutils-compatible):
//
//	<64-char lowercase hex sha256 | 128-char lowercase hex sha512>  <relative-path>
//
// The two-space separator matches GNU coreutils sha256sum/sha512sum output; a
// single space or a " *" binary marker is also accepted. The digest algorithm
// is identified unambiguously by hex length (64 -> SHA-256, 128 -> SHA-512),
// so a manifest may even mix entries of different algorithms; each entry is
// verified against its own algorithm. Manifests are treated as potentially
// hostile input: entries with native separators, parent-directory traversal,
// empty paths, malformed digests, duplicate paths or trailing garbage are
// rejected with an error rather than silently accepted.
package manifest

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"airlock/internal/checksum"
)

// Entry is a single manifest line: an expected digest and a relative path.
type Entry struct {
	Digest    string             // lowercase hex, 64 (sha256) or 128 (sha512) chars
	Path      string             // slash-separated, canonical
	Algorithm checksum.Algorithm // sha256 or sha512, derived from Digest length
}

// Manifest is an ordered, deduplicated set of entries.
type Manifest struct {
	Entries []Entry
}

// EntryError describes why a manifest line could not be parsed. Line numbers
// are 1-based for operator-friendly diagnostics.
type EntryError struct {
	Line   int
	Reason string
}

func (e EntryError) Error() string {
	return fmt.Sprintf("manifest: line %d: %s", e.Line, e.Reason)
}

// ParseError aggregates per-line parse failures. A manifest with any invalid
// line is rejected in full; partial acceptance is never permitted because a
// failed verification must never silently produce a successful assessment.
type ParseError struct {
	Errors []EntryError
}

func (p *ParseError) Error() string {
	if len(p.Errors) == 0 {
		return "manifest: parse failed"
	}
	parts := make([]string, len(p.Errors))
	for i, e := range p.Errors {
		parts[i] = e.Error()
	}
	return "manifest: " + strings.Join(parts, "; ")
}

// Parse reads and validates a manifest from r.
func Parse(r io.Reader) (*Manifest, error) {
	scanner := bufio.NewScanner(r)
	// Guard against absurdly long lines (resource exhaustion).
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	var m Manifest
	seen := make(map[string]int, 1024) // path -> first line number; presized to cut resizes on large manifests
	var entryErrors []EntryError
	lineNo := 0

	for scanner.Scan() {
		lineNo++
		raw := scanner.Text()
		trimmed := strings.TrimRight(raw, "\r") // tolerate CRLF input files
		if strings.TrimSpace(trimmed) == "" {
			entryErrors = append(entryErrors, EntryError{lineNo, "empty line"})
			continue
		}
		e, err := parseLine(trimmed)
		if err != nil {
			entryErrors = append(entryErrors, EntryError{lineNo, err.Error()})
			continue
		}
		if first, dup := seen[e.Path]; dup {
			entryErrors = append(entryErrors, EntryError{lineNo,
				fmt.Sprintf("duplicate path %q (first seen on line %d)", e.Path, first)})
			continue
		}
		seen[e.Path] = lineNo
		m.Entries = append(m.Entries, e)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("manifest: reading input: %w", err)
	}
	if len(entryErrors) > 0 {
		return nil, &ParseError{Errors: entryErrors}
	}
	if len(m.Entries) == 0 {
		return nil, &ParseError{Errors: []EntryError{{0, "no entries"}}}
	}
	return &m, nil
}

// parseLine validates one manifest line.
func parseLine(line string) (Entry, error) {
	// Split on the first run of whitespace. The remainder is the path, which
	// may itself contain spaces but must not contain control characters.
	digestPart, pathPart, ok := strings.Cut(line, "  ")
	if !ok {
		// Fall back to single-space or " *" (binary marker) separators.
		idx := strings.IndexAny(line, " \t")
		if idx < 0 {
			return Entry{}, errors.New("malformed entry: missing path")
		}
		digestPart = line[:idx]
		pathPart = strings.TrimLeft(line[idx:], " \t")
		pathPart = strings.TrimPrefix(pathPart, "*")
	}
	algo, valid := checksum.DetectAlgorithm(digestPart)
	if !valid {
		return Entry{}, fmt.Errorf("malformed entry: invalid digest %q", truncate(digestPart, 80))
	}
	if pathPart == "" {
		return Entry{}, errors.New("malformed entry: missing path")
	}
	for _, r := range pathPart {
		if r < 0x20 || r == 0x7f {
			return Entry{}, errors.New("malformed entry: control character in path")
		}
	}
	if err := validatePath(pathPart); err != nil {
		return Entry{}, err
	}
	return Entry{Digest: strings.ToLower(digestPart), Path: pathPart, Algorithm: algo}, nil
}

// validatePath validates the slash-separated on-disk format, not the
// host's native path format. Absolute POSIX paths remain parseable for
// coreutils compatibility. Windows also accepts its own drive-absolute paths
// as emitted by checksum, but never drive-relative or UNC paths.
func validatePath(p string) error {
	if p == "" {
		return errors.New("unsafe path: empty")
	}
	if strings.ContainsRune(p, '\\') {
		return fmt.Errorf("unsafe path %q: Windows-style separators are not supported", p)
	}
	body := p
	if runtime.GOOS == "windows" {
		native := filepath.FromSlash(p)
		if volume := filepath.VolumeName(native); volume != "" {
			if len(volume) != 2 || volume[1] != ':' || !filepath.IsAbs(native) {
				return fmt.Errorf("unsafe path %q: unsupported Windows volume or relative drive path", p)
			}
			body = p[2:]
		}
	}
	for _, component := range strings.Split(body, "/") {
		if component == ".." {
			return fmt.Errorf("unsafe path %q: parent traversal is not allowed", p)
		}
	}
	if path.Clean(body) != body || body == "." || body == "/" {
		return fmt.Errorf("unsafe path %q: not a canonical file path", p)
	}
	if runtime.GOOS == "windows" {
		rel := strings.TrimPrefix(body, "/")
		if !filepath.IsLocal(filepath.FromSlash(rel)) {
			return fmt.Errorf("unsafe path %q: invalid Windows file path", p)
		}
		for _, component := range strings.Split(rel, "/") {
			if strings.HasSuffix(component, ".") || strings.HasSuffix(component, " ") {
				return fmt.Errorf("unsafe path %q: ambiguous Windows file path", p)
			}
		}
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ParseFile reads and validates a manifest from disk.
func ParseFile(path string) (*Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening manifest: %w", err)
	}
	defer f.Close()
	return Parse(f)
}

// Sorted returns a copy of the entries ordered by path for deterministic
// output. The original manifest is not modified.
func (m *Manifest) Sorted() []Entry {
	out := make([]Entry, len(m.Entries))
	copy(out, m.Entries)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
