package valkey

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// pastDeadlineContext reports a deadline already passed while its timer has
// not yet published Err, the window a socket deadline can fire inside.
type pastDeadlineContext struct{ context.Context }

func (pastDeadlineContext) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }

// deadlineIgnoringConn lets the exchange complete after the deadline, as a
// reply already buffered before the socket deadline fired does.
type deadlineIgnoringConn struct{ net.Conn }

func (deadlineIgnoringConn) SetDeadline(time.Time) error { return nil }

// A complete reply read after the operation's deadline has passed is still
// refused with DeadlineExceeded, even before the context timer publishes Err:
// a reply past the deadline never grants admission.
func TestACompleteReplyPastTheDeadlineIsRefused(t *testing.T) {
	transport, _ := nativeFixture(t, func([]string) string { return nativeArray([]string{"current", "x"}) })
	dial := transport.dial
	transport.dial = func(ctx context.Context, address string) (net.Conn, error) {
		conn, err := dial(ctx, address)
		if err != nil {
			return nil, err
		}
		return deadlineIgnoringConn{conn}, nil
	}
	reply, err := transport.executeReadOnlyScript(pastDeadlineContext{context.Background()}, currentCheckScript, []string{"key"}, []string{"expected"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("a reply read past the deadline was not refused as exceeded", err, reply)
	}
}

// refusingDeadlineConn refuses its nth and later deadlines, as a socket closed
// underneath the owner does.
type refusingDeadlineConn struct {
	net.Conn
	calls *int
	from  int
}

func (c refusingDeadlineConn) SetDeadline(at time.Time) error {
	*c.calls++
	if *c.calls >= c.from {
		return errors.New("socket closed")
	}
	return c.Conn.SetDeadline(at)
}

// A connection that cannot take the operation's deadline is never used: the
// owner cannot bound its IO, so the outcome is unknown before any request.
func TestAConnectionRefusingItsDeadlineIsNotUsed(t *testing.T) {
	for name, from := range map[string]int{"at dial": 1, "at reuse": 2} {
		t.Run(name, func(t *testing.T) {
			transport, fixture := nativeFixture(t, func([]string) string { return nativeArray([]string{"current", "x"}) })
			dial := transport.dial
			calls := 0
			transport.dial = func(ctx context.Context, address string) (net.Conn, error) {
				conn, err := dial(ctx, address)
				if err != nil {
					return nil, err
				}
				return refusingDeadlineConn{Conn: conn, calls: &calls, from: from}, nil
			}
			_, err := transport.executeReadOnlyScript(context.Background(), currentCheckScript, []string{"key"}, []string{"expected"})
			if !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatal("a connection without a deadline was used", err)
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			for _, request := range fixture.requests {
				if len(request) > 0 && request[0] == "EVAL" {
					t.Fatal("a request was sent on a connection without a deadline")
				}
			}
		})
	}
}
