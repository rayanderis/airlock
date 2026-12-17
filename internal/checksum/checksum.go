// Package checksum implements offline cryptographic checksum computation and
// verification for the Airlock project. It uses only the Go standard library
// (crypto/sha256, crypto/sha512, encoding/hex, crypto/subtle).
//
// Security notes:
//   - Hashing is streaming: files of arbitrary size are never fully loaded
//     into memory.
//   - Digest comparison is constant-time (crypto/subtle) to avoid leaking
//     information through timing side channels on the comparison itself.
//   - All imported input is treated as potentially hostile; malformed input
//     must produce explicit errors, never silent success.
//
// Algorithms: SHA-256 (default, backward compatible) and SHA-512. The digest
// algorithm is identified unambiguously by its hex length (64 chars for
// SHA-256, 128 for SHA-512), which keeps manifests compatible with the
// coreutils sha256sum(1) and sha512sum(1) formats.
package checksum

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
	"sync"
)

// HexLength is the length of a lowercase hex-encoded SHA-256 digest.
const HexLength = sha256.Size * 2

// HexLengthSHA512 is the length of a lowercase hex-encoded SHA-512 digest.
const HexLengthSHA512 = sha512.Size * 2

// Algorithm identifies a hash function used for artifact digests.
type Algorithm string

const (
	// SHA256 is the default digest algorithm.
	SHA256 Algorithm = "sha256"
	// SHA512 provides 128-hex-character digests, compatible with
	// coreutils sha512sum(1).
	SHA512 Algorithm = "sha512"
)

// ParseAlgorithm maps a user-supplied name (case-insensitive, hyphen optional)
// to a supported Algorithm. Unknown names are an explicit error.
func ParseAlgorithm(name string) (Algorithm, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "sha256", "sha-256":
		return SHA256, nil
	case "sha512", "sha-512":
		return SHA512, nil
	default:
		return "", fmt.Errorf("unsupported digest algorithm %q (supported: sha256, sha512)", name)
	}
}

// String returns the canonical name of the algorithm.
func (a Algorithm) String() string { return string(a) }

// HexLength returns the length of a lowercase hex-encoded digest for the
// algorithm. Unknown algorithms report 0 so callers can detect misuse.
func (a Algorithm) HexLength() int {
	switch a {
	case SHA256:
		return sha256.Size * 2
	case SHA512:
		return sha512.Size * 2
	default:
		return 0
	}
}

// New returns a fresh hash.Hash for the algorithm. Unknown algorithms are an
// explicit error rather than a silent default.
func (a Algorithm) New() (hash.Hash, error) {
	switch a {
	case SHA256:
		return sha256.New(), nil
	case SHA512:
		return sha512.New(), nil
	default:
		return nil, fmt.Errorf("checksum: unsupported digest algorithm %q", string(a))
	}
}

// ErrDigestMismatch indicates that a file's computed digest did not match the
// expected digest.
var ErrDigestMismatch = errors.New("checksum: digest mismatch")

// isHexLower reports whether s is a non-empty, well-formed, strictly
// lowercase hexadecimal string. Uppercase is rejected because the canonical
// manifest form is lowercase; mixed-case digests are hostile ambiguity.
func isHexLower(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		default:
			return false
		}
	}
	return true
}

// ValidHexDigest reports whether s is a well-formed lowercase hex SHA-256
// digest. It is used to reject hostile or malformed manifest entries before
// any comparison is attempted. Retained for backward compatibility; see also
// ValidDigest and DetectAlgorithm.
func ValidHexDigest(s string) bool {
	return ValidDigest(s, SHA256)
}

// ValidDigest reports whether s is a well-formed lowercase hex digest for the
// given algorithm (correct length and hex-only).
func ValidDigest(s string, a Algorithm) bool {
	n := a.HexLength()
	if n == 0 || len(s) != n {
		return false
	}
	return isHexLower(s)
}

// DetectAlgorithm identifies the digest algorithm implied by a well-formed
// lowercase hex digest string. Detection is by length: 64 hex characters
// implies SHA-256, 128 implies SHA-512. It returns false for any other
// length or for non-hex / uppercase content, so callers never have to guess.
func DetectAlgorithm(s string) (Algorithm, bool) {
	if !isHexLower(s) {
		return "", false
	}
	switch len(s) {
	case sha256.Size * 2:
		return SHA256, true
	case sha512.Size * 2:
		return SHA512, true
	default:
		return "", false
	}
}

// HashFile streams the file at path through SHA-256 and returns the lowercase
// hex-encoded digest. The file is never fully buffered in memory.
func HashFile(path string) (string, error) {
	return HashFileWith(SHA256, path)
}

// hashBufferSize is the streaming read-buffer size for file hashing. Chosen by
// measurement (docs/benchmarks.md): large enough to amortise read/Write-call
// overhead on big files, small enough to stay cache-friendly on small ones.
const hashBufferSize = 256 * 1024

// hashBufferPool recycles read buffers across HashFileWith calls. Hashing
// many small files otherwise allocates a fresh copy buffer per file (the
// measured 33 KB/op baseline); pooling removes that allocation traffic.
var hashBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, hashBufferSize)
		return &b
	},
}

// HashFileWith streams the file at path through the chosen algorithm and
// returns the lowercase hex-encoded digest. The file is never fully buffered
// in memory.
func HashFileWith(a Algorithm, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("opening %s: %w", path, err)
	}
	defer f.Close()

	h, err := a.New()
	if err != nil {
		return "", err
	}
	bp := hashBufferPool.Get().(*[]byte)
	defer hashBufferPool.Put(bp)
	if err := streamHash(f, h, *bp); err != nil {
		return "", fmt.Errorf("reading %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// streamHash feeds r through h using a caller-supplied buffer. It deliberately
// avoids io.Copy/io.CopyBuffer: *os.File implements io.WriterTo, so those
// helpers delegate to File.WriteTo, which falls back to genericWriteTo ->
// io.Copy with a nil buffer and allocates a fresh 32 KiB copy buffer on every
// call (measured: 33 KB/op, docs/benchmarks.md). A direct Read/Write loop over
// a pooled buffer allocates nothing per call.
func streamHash(r io.Reader, h hash.Hash, buf []byte) error {
	for {
		nr, rerr := r.Read(buf)
		if nr > 0 {
			if _, werr := h.Write(buf[:nr]); werr != nil {
				return werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return nil
			}
			return rerr
		}
	}
}

// HashBytes returns the lowercase hex-encoded SHA-256 digest of data.
func HashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// HashBytesWith returns the lowercase hex-encoded digest of data using the
// chosen algorithm. Unknown algorithms are an explicit error.
func HashBytesWith(a Algorithm, data []byte) (string, error) {
	h, err := a.New()
	if err != nil {
		return "", err
	}
	h.Write(data) // hash.Hash.Write never returns an error per io.Writer contract
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyDigest compares an expected hex digest against a computed one using a
// constant-time comparison. It returns ErrDigestMismatch (wrapped with context)
// when they differ. Digests of differing length are always a mismatch:
// subtle.ConstantTimeCompare returns 0 for unequal lengths, which is reported
// explicitly rather than silently accepted.
func VerifyDigest(path, expectedHex, computedHex string) error {
	expected, err1 := hex.DecodeString(expectedHex)
	computed, err2 := hex.DecodeString(computedHex)
	if err1 != nil || err2 != nil {
		return fmt.Errorf("%w: non-hex digest for %s", ErrDigestMismatch, path)
	}
	if len(expected) != len(computed) {
		return fmt.Errorf("%w: %s (expected %d bytes, computed %d bytes)",
			ErrDigestMismatch, path, len(expected), len(computed))
	}
	if subtle.ConstantTimeCompare(expected, computed) != 1 {
		return fmt.Errorf("%w: %s (expected %s, computed %s)",
			ErrDigestMismatch, path, expectedHex, computedHex)
	}
	return nil
}

// NewHasher exposes a fresh SHA-256 hash.Hash for callers that need to build
// composite digests (e.g. SBOM analysis in later milestones). For other
// algorithms use Algorithm.New().
func NewHasher() hash.Hash { return sha256.New() }
