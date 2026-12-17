package checksum

import (
	"strings"
	"testing"
)

// FuzzNormalize exercises the digest normalization and validation surface:
// ParseAlgorithm, DetectAlgorithm, ValidDigest and VerifyDigest.
//
// Properties checked (Phase 6):
//   - no input may panic;
//   - normalization is idempotent: ParseAlgorithm(a.String()) == a;
//   - DetectAlgorithm agrees with ValidDigest (detection iff well-formed);
//   - VerifyDigest accepts equal valid digests and rejects any mismatch,
//     including length mismatches; it never silently accepts bad input.
func FuzzNormalize(f *testing.F) {
	f.Add("sha256", strings.Repeat("a", 64))
	f.Add("SHA-512", strings.Repeat("b", 128))
	f.Add("md5", "")
	f.Add("sha256", strings.Repeat("A", 64)) // uppercase: must be rejected
	f.Add("sha512", strings.Repeat("0", 127))
	f.Add("sha256", strings.Repeat("a", 63))
	f.Fuzz(func(t *testing.T, name, digest string) {
		// ParseAlgorithm must never panic and must normalize consistently.
		a, err := ParseAlgorithm(name)
		if err == nil {
			if a != SHA256 && a != SHA512 {
				t.Fatalf("ParseAlgorithm(%q) returned unknown algorithm %q with nil error", name, a)
			}
			// Idempotent normalization: canonical name re-parses to itself.
			again, err2 := ParseAlgorithm(a.String())
			if err2 != nil || again != a {
				t.Fatalf("normalization not idempotent for %q: got (%q,%v) then (%q,%v)",
					name, a, err2, again, err2)
			}
			// HexLength must match the algorithm's digest size.
			want := 64
			if a == SHA512 {
				want = 128
			}
			if a.HexLength() != want {
				t.Fatalf("algorithm %q HexLength = %d, want %d", a, a.HexLength(), want)
			}
		} else {
			// Unknown algorithms must yield empty canonical names and zero length.
			if a.HexLength() != 0 {
				t.Fatalf("rejected algorithm %q reports HexLength %d", a, a.HexLength())
			}
		}

		// DetectAlgorithm and ValidDigest must agree.
		detected, ok := DetectAlgorithm(digest)
		valid := ValidDigest(digest, SHA256) || ValidDigest(digest, SHA512)
		if ok != valid {
			t.Fatalf("DetectAlgorithm(%q) ok=%v disagrees with ValidDigest valid=%v (len %d)",
				digest, ok, valid, len(digest))
		}
		if ok {
			// A detected digest is always verifiable against itself.
			if err := VerifyDigest("f", digest, digest); err != nil {
				t.Fatalf("VerifyDigest rejected a well-formed digest %q: %v", digest, err)
			}
			// Detection length must match the algorithm's hex length.
			if len(digest) != detected.HexLength() {
				t.Fatalf("detected %q for digest of length %d", detected, len(digest))
			}
		}

		// VerifyDigest: equal well-formed digests of the same algorithm verify;
		// anything else must be an explicit mismatch error.
		if ValidDigest(digest, SHA256) {
			if err := VerifyDigest("f", digest, strings.ToLower(digest)); err != nil {
				t.Fatalf("VerifyDigest rejected equal digests: %v", err)
			}
		}
		other := digest + "0"
		if err := VerifyDigest("f", digest, other); err == nil {
			t.Fatalf("VerifyDigest accepted mismatched digests (%q vs %q)", digest, other)
		}
	})
}
