package main

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// TestOperatorRequestFileRoundTrips pins that the private request file can
// be written and read back, although operatorRequest refuses implicit JSON.
func TestOperatorRequestFileRoundTrips(t *testing.T) {
	t.Parallel()
	want := operatorRequest{Command: identity.CommandID("command"), Key: bytes.Repeat([]byte{'a'}, 64)}
	encoded, err := encodeOperatorRequest(want)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var got operatorRequest
	if err := decodeOperatorRequest(encoded, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Command != want.Command || !bytes.Equal(got.Key, want.Key) {
		t.Fatalf("round trip = %q %q, want %q %q", got.Command, got.Key, want.Command, want.Key)
	}
}
