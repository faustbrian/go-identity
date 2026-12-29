package valkey

import (
	"io"
	"strings"
	"testing"
)

// The frame reader accepts each structural bound at its limit and refuses
// one step past it on a complete frame, so the refusal comes from the
// bound and not from a truncated stream.
func TestBoundedResponseReaderStructuralBounds(t *testing.T) {
	ints := func(n int) string { return strings.Repeat(":1\r\n", n) }
	for name, tc := range map[string]struct {
		wire string
		ok   bool
	}{
		"a scalar at depth four":          {"*1\r\n*1\r\n*1\r\n*1\r\n:1\r\n", true},
		"exactly 64 nodes":                {"*2\r\n*32\r\n" + ints(32) + "*29\r\n" + ints(29), true},
		"a 65th node":                     {"*3\r\n*32\r\n" + ints(32) + "*29\r\n" + ints(29) + ":1\r\n", false},
		"a complete 33-item array":        {"*33\r\n" + ints(33), false},
		"a complete 129-byte bulk":        {"$129\r\n" + strings.Repeat("x", 129) + "\r\n", false},
		"a bulk ending in a bare newline": {"$1\r\nab\n", false},
	} {
		got, err := io.ReadAll(newBoundedResponseReader(strings.NewReader(tc.wire)))
		if tc.ok != (err == nil && string(got) == tc.wire) {
			t.Fatal("a frame bound moved", name, err)
		}
	}
}
