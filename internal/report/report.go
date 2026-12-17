// Package report renders verification results in deterministic machine-readable
// (JSON) and human-readable (text) forms.
//
// Reporting is deliberately separated from verification logic: verifiers produce
// []Result values, and this package only formats them. Output ordering is
// deterministic (results are sorted by path) so that repeated runs on identical
// input produce byte-identical reports — a requirement for reproducible
// pipelines and evidence bundles.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Status classifies the outcome for a single artifact.
type Status string

const (
	// StatusOK means the artifact's computed digest matched the expected digest.
	StatusOK Status = "ok"
	// StatusMismatch means the computed digest differed from the expected one.
	StatusMismatch Status = "mismatch"
	// StatusMissing means the artifact could not be read (missing or inaccessible).
	StatusMissing Status = "missing"
	// StatusError means verification failed for some other explicit reason.
	StatusError Status = "error"
	// StatusUnexpected means the file exists under the scan root but is not
	// listed in the manifest (verify -strict). Strict mode treats it as a
	// verification failure: an incomplete manifest must never pass silently.
	StatusUnexpected Status = "unexpected"
	// StatusAdded means the path is present in the current manifest only
	// (compare).
	StatusAdded Status = "added"
	// StatusRemoved means the path is present in the baseline manifest only
	// (compare).
	StatusRemoved Status = "removed"
	// StatusChanged means the path is present in both manifests with
	// different digests (compare).
	StatusChanged Status = "changed"
)

// Result is the verification outcome for one artifact.
type Result struct {
	Path      string `json:"path"`
	Status    Status `json:"status"`
	Algorithm string `json:"algorithm,omitempty"`
	Expected  string `json:"expected,omitempty"`
	Computed  string `json:"computed,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// algoLabel returns the digest algorithm name to display for a result,
// defaulting to sha256 when unset (backward compatibility with hand-built
// results).
func algoLabel(r Result) string {
	if r.Algorithm == "" {
		return "sha256"
	}
	return r.Algorithm
}

// Sort orders results deterministically by path.
func Sort(results []Result) {
	sort.SliceStable(results, func(i, j int) bool { return results[i].Path < results[j].Path })
}

// AllOK reports whether every result is StatusOK. An empty result set is NOT
// considered successful: a failed or incomplete verification must never silently
// produce a successful assessment.
func AllOK(results []Result) bool {
	if len(results) == 0 {
		return false
	}
	for _, r := range results {
		if r.Status != StatusOK {
			return false
		}
	}
	return true
}

// JSON writes a deterministic JSON report to w.
func JSON(w io.Writer, results []Result) error {
	sorted := make([]Result, len(results))
	copy(sorted, results)
	Sort(sorted)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(struct {
		Tool    string   `json:"tool"`
		Version string   `json:"version"`
		Results []Result `json:"results"`
	}{Tool: "airlock", Version: Version, Results: sorted})
}

// Version is stamped by the main package at build time via -ldflags; the
// default here keeps test output deterministic.
var Version = "dev"

// Text writes a deterministic human-readable report to w.
func Text(w io.Writer, results []Result) error {
	return TextWith(w, results, TextOptions{})
}

// TextOptions controls human-readable rendering.
type TextOptions struct {
	// Quiet suppresses per-result lines; only the summary and verdict print.
	Quiet bool
	// Verbose prints full digests instead of truncated ones.
	Verbose bool
}

// TextWith writes the human-readable report honoring opts. The summary and
// verdict always print, even in quiet mode: a failed verification must never
// pass silently.
func TextWith(w io.Writer, results []Result, opts TextOptions) error {
	sorted := make([]Result, len(results))
	copy(sorted, results)
	Sort(sorted)

	var b strings.Builder
	okCount := 0
	unexpectedCount := 0
	for _, r := range sorted {
		switch r.Status {
		case StatusOK:
			okCount++
			if !opts.Quiet {
				digest := r.Computed
				if !opts.Verbose {
					digest = shortDigest(digest)
				}
				fmt.Fprintf(&b, "OK       %s (%s:%s)\n", r.Path, algoLabel(r), digest)
			}
		case StatusMismatch:
			if !opts.Quiet {
				fmt.Fprintf(&b, "MISMATCH %s\n  expected: %s:%s\n  computed: %s:%s\n",
					r.Path, algoLabel(r), r.Expected, algoLabel(r), r.Computed)
			}
		case StatusMissing:
			if !opts.Quiet {
				fmt.Fprintf(&b, "MISSING  %s (%s)\n", r.Path, r.Detail)
			}
		case StatusUnexpected:
			unexpectedCount++
			if !opts.Quiet {
				fmt.Fprintf(&b, "UNEXPECTED %s (%s)\n", r.Path, r.Detail)
			}
		default:
			if !opts.Quiet {
				fmt.Fprintf(&b, "ERROR    %s (%s)\n", r.Path, r.Detail)
			}
		}
	}
	fmt.Fprintf(&b, "%d of %d artifacts verified\n", okCount, len(sorted))
	if unexpectedCount > 0 {
		fmt.Fprintf(&b, "%d unexpected file(s) not in manifest\n", unexpectedCount)
	}
	if okCount == len(sorted) && len(sorted) > 0 {
		fmt.Fprint(&b, "VERIFICATION PASSED\n")
	} else {
		fmt.Fprint(&b, "VERIFICATION FAILED\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// TextCompare writes a deterministic human-readable difference report for
// compare results: one line per difference (ADDED / REMOVED / CHANGED, sorted
// by path), then a summary and verdict. As with verification, only an empty
// difference set is a pass: "COMPARISON PASSED" never prints alongside a
// difference.
func TextCompare(w io.Writer, results []Result) error {
	sorted := make([]Result, len(results))
	copy(sorted, results)
	Sort(sorted)

	var b strings.Builder
	added, removed, changed := 0, 0, 0
	for _, r := range sorted {
		switch r.Status {
		case StatusAdded:
			added++
			fmt.Fprintf(&b, "ADDED    %s (%s)\n", r.Path, r.Detail)
		case StatusRemoved:
			removed++
			fmt.Fprintf(&b, "REMOVED  %s (%s)\n", r.Path, r.Detail)
		case StatusChanged:
			changed++
			fmt.Fprintf(&b, "CHANGED  %s (%s)\n", r.Path, r.Detail)
			fmt.Fprintf(&b, "  baseline: %s\n  current:  %s\n", r.Expected, r.Computed)
		default:
			// Unknown statuses are surfaced, never silently dropped.
			fmt.Fprintf(&b, "ERROR    %s (%s)\n", r.Path, r.Detail)
		}
	}
	fmt.Fprintf(&b, "%d difference(s): %d added, %d removed, %d changed\n", len(sorted), added, removed, changed)
	if len(sorted) == 0 {
		fmt.Fprint(&b, "COMPARISON PASSED\n")
	} else {
		fmt.Fprint(&b, "COMPARISON FAILED\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func shortDigest(d string) string {
	if len(d) > 16 {
		return d[:16] + "…"
	}
	return d
}
