package checksum

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestPhase5AlgorithmString pins Algorithm.String, the label the CLI renders
// in manifests, text reports and compare output. An unset Algorithm must not
// panic and must round-trip through String verbatim.
func TestPhase5AlgorithmString(t *testing.T) {
	cases := []struct {
		a    Algorithm
		want string
	}{
		{SHA256, "sha256"},
		{SHA512, "sha512"},
		{Algorithm("weird"), "weird"},
		{Algorithm(""), ""},
	}
	for _, c := range cases {
		if got := c.a.String(); got != c.want {
			t.Errorf("Algorithm(%q).String() = %q, want %q", string(c.a), got, c.want)
		}
	}
}

// TestPhase5HashFileWithReadErrorFailsLoudly pins the post-open read-error
// path: opening a directory succeeds, but reading it fails, and a failed read
// must surface as an error naming the path — never as a plausible digest.
// A failed verification must never silently produce a successful assessment.
func TestPhase5HashFileWithReadErrorFailsLoudly(t *testing.T) {
	dir := t.TempDir()
	for _, a := range []Algorithm{SHA256, SHA512} {
		got, err := HashFileWith(a, dir)
		if err == nil {
			t.Fatalf("HashFileWith(%s, dir) returned digest %q with nil error; want read error", a, got)
		}
		if got != "" {
			t.Errorf("digest = %q, want empty string on error", got)
		}
		if !strings.Contains(err.Error(), dir) {
			t.Errorf("error %v should name the failing path", err)
		}
	}
	if _, err := HashFile(dir); err == nil {
		t.Error("HashFile(dir) unexpectedly succeeded; want read error")
	}
}

// TestPhase5ConcurrentHashing pins thread-safety of the hashing helpers under
// the race detector: the same input always yields the same digest regardless
// of which goroutine computes it. Part of the phase-5 -race gate.
func TestPhase5ConcurrentHashing(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "payload.bin")
	payload := []byte(strings.Repeat("airlock-payload-", 500))
	if err := os.WriteFile(f, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	want256 := HashBytes(payload)
	want512, err := HashBytesWith(SHA512, payload)
	if err != nil {
		t.Fatal(err)
	}

	const goroutines, iterations = 8, 25
	errCh := make(chan string, goroutines*2)
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				got, err := HashFile(f)
				if err != nil {
					errCh <- fmt.Sprintf("HashFile: %v", err)
					return
				}
				if got != want256 {
					errCh <- fmt.Sprintf("sha256 mismatch: got %s want %s", got, want256)
					return
				}
				got512, err := HashFileWith(SHA512, f)
				if err != nil {
					errCh <- fmt.Sprintf("HashFileWith: %v", err)
					return
				}
				if got512 != want512 {
					errCh <- fmt.Sprintf("sha512 mismatch: got %s want %s", got512, want512)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Error(msg)
	}
}
