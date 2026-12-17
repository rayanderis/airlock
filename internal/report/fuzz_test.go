package report

import (
	"bytes"
	"encoding/json"
	"testing"
	"unicode/utf8"
)

// FuzzJSONRoundTrip exercises the machine-readable serialization path.
//
// Properties checked (Phase 6):
//   - JSON output is deterministic: identical inputs produce identical bytes;
//   - round-trip correctness: for valid-UTF-8 inputs the encoded report
//     decodes back field-for-field;
//   - invalid UTF-8 inputs: encoding/json replaces invalid bytes with
//     U+FFFD on encode (documented Go behavior). The decode→encode→decode
//     cycle must converge: after one normalization pass the data is stable;
//   - sorting is deterministic;
//   - no input panics the renderer.
func FuzzJSONRoundTrip(f *testing.F) {
	f.Add("a.txt", string(StatusOK), "sha256", "", "", "")
	f.Add("b.txt", string(StatusMismatch), "sha512", "deadbeef", "beef", "detail")
	f.Add("", string(StatusMissing), "", "", "", "")
	f.Add("path with spaces", string(StatusUnexpected), "sha256", "", "", "")
	f.Add("", "0", "\xfa", "", "", "") // invalid UTF-8 byte: replaced by U+FFFD
	f.Fuzz(func(t *testing.T, path string, status string, algo string, expected string, computed string, detail string) {
		in := []Result{{Path: path, Status: Status(status), Algorithm: algo,
			Expected: expected, Computed: computed, Detail: detail}}

		var buf1, buf2 bytes.Buffer
		if err := JSON(&buf1, in); err != nil {
			t.Fatalf("JSON returned error: %v", err)
		}
		if err := JSON(&buf2, in); err != nil {
			t.Fatalf("JSON returned error: %v", err)
		}
		// Determinism: same input, byte-identical output.
		if !bytes.Equal(buf1.Bytes(), buf2.Bytes()) {
			t.Fatal("JSON output is not deterministic")
		}

		type envelope struct {
			Tool    string   `json:"tool"`
			Version string   `json:"version"`
			Results []Result `json:"results"`
		}
		var dec envelope
		if err := json.Unmarshal(buf1.Bytes(), &dec); err != nil {
			t.Fatalf("JSON output does not decode: %v", err)
		}
		if dec.Tool != "airlock" {
			t.Fatalf("report tool = %q, want airlock", dec.Tool)
		}
		if len(dec.Results) != 1 {
			t.Fatalf("decoded %d results, want 1", len(dec.Results))
		}
		got := dec.Results[0]

		validUTF8 := utf8.ValidString(path) && utf8.ValidString(status) &&
			utf8.ValidString(algo) && utf8.ValidString(expected) &&
			utf8.ValidString(computed) && utf8.ValidString(detail)
		if validUTF8 {
			// Exact round-trip for well-formed input.
			if got.Path != path || got.Status != Status(status) ||
				got.Algorithm != algo || got.Expected != expected ||
				got.Computed != computed || got.Detail != detail {
				t.Fatalf("round-trip mismatch: %+v vs %+v", got, in[0])
			}
		} else {
			// Invalid UTF-8: the encoder replaces invalid bytes with U+FFFD
			// (escaped as \ufffd); decoding yields valid U+FFFD text, which
			// re-encodes as raw bytes. The cycle must converge after one
			// normalization pass: decode(encode(decode(encode(in)))) == decode(encode(in)).
			var buf3 bytes.Buffer
			if err := JSON(&buf3, dec.Results); err != nil {
				t.Fatalf("re-encode failed: %v", err)
			}
			var dec2 envelope
			if err := json.Unmarshal(buf3.Bytes(), &dec2); err != nil {
				t.Fatalf("re-encoded output does not decode: %v", err)
			}
			if len(dec2.Results) != 1 {
				t.Fatalf("re-decoded %d results, want 1", len(dec2.Results))
			}
			got2 := dec2.Results[0]
			if got2.Path != got.Path || got2.Status != got.Status ||
				got2.Algorithm != got.Algorithm || got2.Expected != got.Expected ||
				got2.Computed != got.Computed || got2.Detail != got.Detail {
				t.Fatalf("invalid-UTF-8 cycle did not converge: %+v vs %+v", got2, got)
			}
			// Normalized data must be valid UTF-8 and stable thereafter.
			if !utf8.ValidString(got2.Path) {
				t.Fatal("normalized path still invalid UTF-8")
			}
		}

		// Sorting must be deterministic and lexicographic.
		rev := []Result{in[0], {Path: path + "\x00", Status: StatusOK}}
		Sort(rev)
		if rev[0].Path > rev[1].Path {
			t.Fatal("Sort produced non-lexicographic order")
		}
	})
}
