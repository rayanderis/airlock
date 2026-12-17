//go:build !unix

package walk

import "testing"

func TestFilesFIFOSkipped(t *testing.T) {
	t.Skip("FIFO policy is POSIX-specific")
}
