package valkey

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/internal/velocity"
)

// A caller that cancels while its pre-effect profile is read gets its own
// cancellation, not the profile failure, and no request is sent. The profile
// reply cancels before it is written and then reports an unavailable
// profile, so the check fails whichever lands first.
func TestCancellationDuringThePreEffectProfileIsTheCallersOutcome(t *testing.T) {
	transport, fixture := nativeFixture(t, func([]string) string { return nativeArray([]string{"current", "x"}) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fixture.mu.Lock()
	fixture.profileReply = func() string {
		cancel()
		return nativeArray([]string{"unavailable", ""})
	}
	fixture.mu.Unlock()
	if _, err := transport.executeReadOnlyScript(ctx, currentCheckScript, []string{"key"}, []string{"expected"}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation during the profile read lost its cause", err)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if len(fixture.requests) != 0 {
		t.Fatal("a request was sent after the caller canceled")
	}
}

// unclosableConn keeps the pipe open when the owner closes it and ignores
// its deadlines, so an in-flight read ends only when the test releases it,
// not on the owner's cancellation or the operation's socket deadline.
type unclosableConn struct{ net.Conn }

func (unclosableConn) Close() error                { return nil }
func (unclosableConn) SetDeadline(time.Time) error { return nil }

// A Close whose own deadline ends while an operation is still draining
// reports that deadline; the owner is closed, and a later Close drains.
func TestCloseReportsItsDeadlineWhileAnOperationDrains(t *testing.T) {
	reached, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	transport, _ := nativeFixture(t, func([]string) string {
		close(reached)
		<-release
		return nativeArray([]string{"current", "x"})
	})
	// Added after the fixture's cleanup, so it runs first: a failed assertion
	// must free the parked server before the fixture waits for its workers.
	t.Cleanup(unblock)
	dial := transport.dial
	transport.dial = func(ctx context.Context, address string) (net.Conn, error) {
		conn, err := dial(ctx, address)
		if err != nil {
			return nil, err
		}
		return unclosableConn{conn}, nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = transport.executeReadOnlyScript(context.Background(), currentCheckScript, []string{"key"}, []string{"expected"})
	}()
	// The operation's request has reached the endpoint, so it is blocked in
	// a read that the owner's cancellation cannot end.
	<-reached
	closing, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := transport.close(closing); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("Close did not report its own deadline while an operation drained", err)
	}
	transport.mu.Lock()
	closed := transport.closed
	transport.mu.Unlock()
	if !closed {
		t.Fatal("a Close that timed out left the owner open")
	}
	unblock()
	<-done
	later, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	if err := transport.close(later); err != nil {
		t.Fatal("a later Close did not drain", err)
	}
}

// waitActive waits until n operations hold the owner.
func waitActive(t *testing.T, transport *nativeTransport, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		transport.mu.Lock()
		active := transport.active
		transport.mu.Unlock()
		if active >= n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the operation never became active")
}

// A held connection finishing after Close marked the owner closed, but before
// the lifetime was cancelled, is closed rather than pooled.
func TestAHeldConnectionFinishingAfterTheClosedMarkIsClosed(t *testing.T) {
	transport, _ := nativeFixture(t, func([]string) string { return "-ERR unused\r\n" })
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	transport.mu.Lock()
	transport.closed, transport.active = true, 1
	slots := len(transport.slots)
	transport.mu.Unlock()
	transport.finishExecution(context.Background(), &nativeConnection{raw: client}, true, false, func() bool { return true }, nil)
	if _, err := server.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("the held connection was left open", err)
	}
	transport.mu.Lock()
	defer transport.mu.Unlock()
	if len(transport.slots) != slots || transport.active != 0 {
		t.Fatal("a connection finishing after the closed mark was pooled or left active", len(transport.slots), transport.active)
	}
	// Let the fixture's own Close find a drained owner.
	transport.closed = false
}

// An operation that receives a slot after the owner was closed returns
// Unavailable without dialling.
func TestASlotReceivedAfterCloseIsNotUsed(t *testing.T) {
	transport, fixture := nativeFixture(t, func([]string) string { return nativeArray([]string{"current", "x"}) })
	var held []*nativeConnection
	for len(transport.slots) > 0 {
		held = append(held, <-transport.slots)
	}
	done := make(chan error, 1)
	go func() {
		_, err := transport.executeReadOnlyScript(context.Background(), currentCheckScript, []string{"key"}, []string{"expected"})
		done <- err
	}()
	waitActive(t, transport, 1)
	transport.mu.Lock()
	transport.closed = true
	transport.mu.Unlock()
	transport.slots <- nil
	if err := <-done; !errors.Is(err, ErrUnavailable) {
		t.Fatal("a slot received after close was used", err)
	}
	fixture.mu.Lock()
	dials := fixture.dials
	fixture.mu.Unlock()
	if dials != 0 {
		t.Fatal("a closed owner dialled", dials)
	}
	transport.mu.Lock()
	transport.closed = false
	transport.mu.Unlock()
	for _, cell := range held {
		transport.slots <- cell
	}
}

// Current authority lost right after velocity.Current proved it stops pending
// recovery and store construction before any native IO. velocity.Current runs
// the eligibility check once, so failing from its second call loses authority
// exactly between that proof and the next one.
func TestAuthorityLostRightAfterItWasProvenStopsBeforeIO(t *testing.T) {
	for _, site := range []string{"pending recovery", "owned store"} {
		t.Run(site, func(t *testing.T) {
			f := newConfirmationFixture(t, 1)
			owner := VelocityRecovery{state: &f.owner}
			ack, err := owner.Confirm(t.Context(), f.lease, f.closure, f.publication, f.confirmation)
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			eligible, err := f.journal.AcknowledgeEligibility(t.Context(), f.lease, f.closure, f.publication, f.confirmation, ack, func(context.Context) error {
				if calls.Add(1) >= 2 {
					return errors.New("private primary failure")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			calls.Store(0)
			chain := velocity.CurrentChain{Lease: f.lease, Closure: f.closure, Publication: f.publication, Confirmation: f.confirmation, Native: ack, Eligibility: eligible}
			coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: f.owner.layout.policy, Keys: f.owner.layout.keys, Store: unusedStore{}, Clock: func() time.Time { return time.UnixMicro(f.db.now) }, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			command := prepareFixture(t, coordinator, "tenant", "authority-attempt", "192.0.2.1")
			var retained [][]risk.Counter
			exact := 0
			journal := bindRecordedJournal(t, f, chain, command, command.Bindings(), &exact, &retained)
			calls.Store(0)
			f.wire.mu.Lock()
			requests := len(f.wire.requests)
			f.wire.mu.Unlock()
			// Control: the same fixture with authority intact gets past the
			// second proof, to the native read or to a built store.
			calls.Store(-1000)
			if site == "pending recovery" {
				if _, err := owner.RecoverPendingCounter(t.Context(), journal, command); !errors.Is(err, ErrUnavailable) || errors.Is(err, risk.ErrVelocityRecoveryUnavailable) {
					t.Fatal("the control did not reach the native receipt read", err)
				}
			} else if store, err := owner.OwnedCounterStore(t.Context(), journal); err != nil || store == nil {
				t.Fatal("the control did not build a store", err)
			}
			f.wire.mu.Lock()
			requests = len(f.wire.requests)
			f.wire.mu.Unlock()
			calls.Store(0)
			if site == "pending recovery" {
				if result, err := owner.RecoverPendingCounter(t.Context(), journal, command); !errors.Is(err, risk.ErrVelocityRecoveryUnavailable) || result != (risk.CounterResult{}) {
					t.Fatal("pending recovery continued after authority was lost", err)
				}
			} else if store, err := owner.OwnedCounterStore(t.Context(), journal); !errors.Is(err, risk.ErrVelocityRecoveryUnavailable) || store != nil {
				t.Fatal("a store was built after authority was lost", err)
			}
			f.wire.mu.Lock()
			sent := len(f.wire.requests) - requests
			f.wire.mu.Unlock()
			if sent != 0 || exact != 0 || len(retained) != 0 {
				t.Fatal("native IO or retention followed the loss of authority", sent)
			}
		})
	}
}
