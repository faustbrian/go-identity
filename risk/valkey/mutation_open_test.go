package valkey

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// A connection opens only when the dialler returns one and the server
// accepts the credential with +OK; an error line in its place refuses.
func TestOpenRefusesANilConnectionOrARefusedCredential(t *testing.T) {
	transport, fixture := nativeFixture(t, func([]string) string { return nativeArray([]string{"done", "effect"}) })
	run := func() error {
		_, err := transport.executeScript(context.Background(), "return {'done','effect'}", []string{"irv2:{tenant}:probe"}, nil)
		return err
	}
	dial := transport.dial
	transport.dial = func(context.Context, string) (net.Conn, error) { return nil, nil }
	nilConn := run()
	transport.dial = dial
	fixture.mu.Lock()
	fixture.startupReply = "-ERR denied\r\n" + strings.TrimPrefix(fixture.startupReply, "+OK\r\n")
	fixture.mu.Unlock()
	denied := run()
	if !errors.Is(nilConn, ErrOutcomeUnknown) || !errors.Is(denied, ErrOutcomeUnknown) {
		t.Fatal("a connection opened without a socket or an accepted credential", nilConn, denied)
	}
}

// The node list is read up to 65536 bytes, trailing newlines included.
func TestParseClusterMapSizeBound(t *testing.T) {
	line := strings.Repeat("a", 40) + " 127.0.0.1:7001@17001,valkey-a.test myself,master - 0 0 1 connected 0-16383"
	for size, ok := range map[int]bool{65536: true, 65537: false} {
		nodes := line + strings.Repeat("\n", size-len(line))
		if _, got := parseClusterMap(nodes, 1, false); got != ok {
			t.Fatal("the node list size bound moved", size)
		}
	}
}
