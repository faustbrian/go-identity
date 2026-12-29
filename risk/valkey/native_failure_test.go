package valkey

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// failingWriteConn refuses writes once fail reports true.
type failingWriteConn struct {
	net.Conn
	fail func() bool
}

func (c failingWriteConn) Write(p []byte) (int, error) {
	if c.fail() {
		return 0, errors.New("socket closed")
	}
	return c.Conn.Write(p)
}

// A request that cannot be written leaves its outcome unknown: the owner
// never reads a reply it did not send.
func TestARequestThatCannotBeWrittenIsUnknown(t *testing.T) {
	transport, fixture := nativeFixture(t, func([]string) string { return nativeArray([]string{"current", "x"}) })
	dial := transport.dial
	transport.dial = func(ctx context.Context, address string) (net.Conn, error) {
		conn, err := dial(ctx, address)
		if err != nil {
			return nil, err
		}
		// The profile reply is written only after the fixture counted the
		// profile, so the first write after it is the EVAL request.
		return failingWriteConn{Conn: conn, fail: func() bool {
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			return fixture.profiles > 0
		}}, nil
	}
	if _, err := transport.executeReadOnlyScript(context.Background(), currentCheckScript, []string{"key"}, []string{"expected"}); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatal("an unwritten request was not unknown", err)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if len(fixture.requests) != 0 {
		t.Fatal("the endpoint received a request the owner failed to write")
	}
}

// A dialer that returns a connection together with an error gets that
// connection closed and no exchange.
func TestADialErrorClosesAnyReturnedConnection(t *testing.T) {
	transport, _ := nativeFixture(t, func([]string) string { return nativeArray([]string{"current", "x"}) })
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	transport.dial = func(context.Context, string) (net.Conn, error) { return client, errors.New("half-open dial") }
	if _, err := transport.executeReadOnlyScript(context.Background(), currentCheckScript, []string{"key"}, []string{"expected"}); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatal("a failed dial was used", err)
	}
	if _, err := client.Write([]byte{0}); !errors.Is(err, net.ErrClosed) && !errors.Is(err, errPipeClosed(t)) {
		t.Fatal("the connection a failed dial returned was left open", err)
	}
}

// Credentials that cannot be written after the TLS handshake leave the
// connection unused and the outcome unknown. Go's TLS 1.3 client flushes its
// handshake in writes that open with handshake or change-cipher-spec records,
// so the first write opening with an application-data record carries AUTH.
func TestCredentialsThatCannotBeWrittenAreUnknown(t *testing.T) {
	transport, fixture := nativeFixture(t, func([]string) string { return nativeArray([]string{"current", "x"}) })
	dial := transport.dial
	transport.dial = func(ctx context.Context, address string) (net.Conn, error) {
		conn, err := dial(ctx, address)
		if err != nil {
			return nil, err
		}
		records := 0
		return failingRecordConn{Conn: conn, records: &records}, nil
	}
	if _, err := transport.executeReadOnlyScript(context.Background(), currentCheckScript, []string{"key"}, []string{"expected"}); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatal("a connection whose credentials were not written was used", err)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.profiles != 0 || len(fixture.requests) != 0 {
		t.Fatal("a connection without credentials exchanged requests")
	}
}

// failingRecordConn refuses the first write that opens with an application-data record.
type failingRecordConn struct {
	net.Conn
	records *int
}

func (c failingRecordConn) Write(p []byte) (int, error) {
	if len(p) > 0 && p[0] == 0x17 {
		*c.records++
		if *c.records == 1 {
			return 0, errors.New("socket closed")
		}
	}
	return c.Conn.Write(p)
}

func errPipeClosed(t *testing.T) error {
	t.Helper()
	a, b := net.Pipe()
	_ = b.Close()
	_, err := a.Write([]byte{0})
	_ = a.Close()
	return err
}

// Continuity lost by another operation while this one is in flight is seen at
// its next profile check, whether the loss lands during its EVAL or during
// the profile read itself, and the operation reports it.
func TestContinuityLostMidOperationIsSeenAtTheProfileCheck(t *testing.T) {
	for name, during := range map[string]string{"during the EVAL": "eval", "during the profile read": "profile"} {
		t.Run(name, func(t *testing.T) {
			var transport *nativeTransport
			transport, fixture := nativeFixture(t, func([]string) string {
				if during == "eval" {
					_ = transport.loseContinuity()
				}
				return nativeArray([]string{"current", "x"})
			})
			if during == "profile" {
				profile := fixture.profileReply
				fixture.profileReply = func() string {
					_ = transport.loseContinuity()
					return profile()
				}
			}
			_, err := transport.executeReadOnlyScript(context.Background(), currentCheckScript, []string{"key"}, []string{"expected"})
			if !errors.Is(err, errNativeContinuity) {
				t.Fatal("continuity lost mid-operation was not reported", err)
			}
		})
	}
}

// WAIT with a zero timeout waits forever, so a remainder under a millisecond
// or past the ten-second bound denies without asking, and a WAIT that cannot
// be written denies too.
func TestReplicaAcknowledgementDeniesWithoutAUsableWait(t *testing.T) {
	cell := &nativeConnection{}
	for name, deadline := range map[string]time.Time{"passed": time.Now(), "sub-millisecond": time.Now().Add(500 * time.Microsecond), "too far": time.Now().Add(11 * time.Second)} {
		if cell.awaitReplica(deadline) {
			t.Fatal("WAIT was accepted with an unusable timeout", name)
		}
	}
	client, server := net.Pipe()
	_ = server.Close()
	clientTLS, _ := nativeTLSFixture(t)
	closed := &nativeConnection{raw: client, secured: tls.Client(client, clientTLS)}
	defer closed.close()
	if closed.awaitReplica(time.Now().Add(time.Second)) {
		t.Fatal("an unwritten WAIT was accepted")
	}
}

// An owner closed while a topology check is starting refuses the probe and
// caches nothing: a closed owner's refusal says nothing about the endpoint.
func TestATopologyCheckRacingCloseRefusesWithoutCaching(t *testing.T) {
	transport, _ := nativeFixture(t, func([]string) string { return "-ERR unused\r\n" })
	if err := transport.checkTopology(context.Background(), time.Now); err != nil {
		t.Fatal("the fixture endpoint failed its first probe", err)
	}
	cached := transport.topologyProbe.at
	err := transport.checkTopology(context.Background(), func() time.Time {
		// Expire the cached result, then close before the probe starts.
		closing, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := transport.close(closing); err != nil {
			t.Error(err)
		}
		return cached.Add(time.Hour)
	})
	if !errors.Is(err, risk.ErrInvalidVelocityRecovery) || !transport.topologyProbe.at.Equal(cached) {
		t.Fatal("a probe of a closed owner ran or was cached", err)
	}
}

// A connection whose operation ends after the owner closed is closed, not
// returned to the pool.
func TestAConnectionFinishingAfterCloseIsClosed(t *testing.T) {
	var transport *nativeTransport
	closing := make(chan error, 1)
	transport, fixture := nativeFixture(t, func([]string) string {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			closing <- transport.close(ctx)
		}()
		// Reply only once Close has marked the owner closed.
		for {
			transport.mu.Lock()
			closed := transport.closed
			transport.mu.Unlock()
			if closed {
				return nativeArray([]string{"current", "x"})
			}
			time.Sleep(time.Millisecond)
		}
	})
	_, _ = transport.executeReadOnlyScript(context.Background(), currentCheckScript, []string{"key"}, []string{"expected"})
	if err := <-closing; err != nil {
		t.Fatal("close did not drain the finishing operation", err)
	}
	fixture.mu.Lock()
	peers := len(fixture.peers)
	fixture.mu.Unlock()
	if peers != 1 || len(transport.slots) != 0 {
		t.Fatal("a connection finishing after close was pooled", peers, len(transport.slots))
	}
}
