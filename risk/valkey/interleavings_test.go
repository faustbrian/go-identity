package valkey

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// installInterleavings sets the hooks for one test and clears them after.
func installInterleavings(t *testing.T, h *interleavings) {
	t.Helper()
	interleavingHooks.Store(h)
	t.Cleanup(func() { interleavingHooks.Store(nil) })
}

// A cancellation landing after preparation but before the external boundary
// still stops the dispatch before any native IO.
func TestDispatchCanceledJustBeforeTheBoundaryPerformsNoIO(t *testing.T) {
	p, keys, c := commandFixture(t, 9)
	layout, err := newCommandLayout("native-test", bytes.Repeat([]byte{1}, 32), p, keys)
	if err != nil {
		t.Fatal(err)
	}
	owner := mutationDispatcher{layout: layout, timeout: time.Second, execute: func(context.Context, commandPlan) ([]string, error) {
		t.Fatal("a canceled dispatch performed IO")
		return nil, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	installInterleavings(t, &interleavings{dispatchBounded: cancel})
	if _, err := owner.mutate(ctx, prepareFixture(t, c, "tenant", "attempt", "192.0.2.1"), [16]byte{1}, dispatchFixtureMarker()); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancellation before the boundary was lost", err)
	}
}

// A cancellation landing right after a fresh connection opens, which no
// caller-visible step separates from the deadline check, ends the operation
// with its own cancellation and no request sent.
func TestCancellationRightAfterOpenSendsNoRequest(t *testing.T) {
	transport, fixture := nativeFixture(t, func([]string) string { return nativeArray([]string{"current", "x"}) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	installInterleavings(t, &interleavings{opened: cancel})
	if _, err := transport.executeReadOnlyScript(ctx, currentCheckScript, []string{"key"}, []string{"expected"}); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancellation right after open lost its outcome", err)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if len(fixture.requests) != 0 {
		t.Fatal("a request was sent after the cancellation")
	}
}

// A cancellation landing after the last slot-map page is answered, before
// the owner checks its context, refuses the map even though every page
// arrived. The fake cancels before it writes the last page, and the seed's
// connection ignores the owner's close and deadline, so the page always
// arrives complete with the context already ended.
func TestCancellationAfterTheLastMapPageRefusesTheMap(t *testing.T) {
	f, nodes := threeShardFake(t)
	dial := f.seed.dial
	var mu sync.Mutex
	var opened []net.Conn
	f.seed.dial = func(ctx context.Context, address string) (net.Conn, error) {
		conn, err := dial(ctx, address)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		opened = append(opened, conn)
		mu.Unlock()
		return unclosableConn{conn}, nil
	}
	// The test closes what the owner could not, before the fake waits for
	// its server side.
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range opened {
			_ = conn.Close()
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	last := false
	mapPages(seedNode(t, nodes), func(index, _ int, values []string) []string {
		if index == 3 {
			last = true
			cancel()
		}
		return values
	})
	if _, err := f.seed.router.read(ctx); !errors.Is(err, ErrUnavailable) || !last {
		t.Fatal("a map read past its cancellation was accepted", err, last)
	}
}

// A cancellation landing after a healthy profile reply, before the probe
// checks its context, refuses the probe: a probe the caller abandoned proves
// nothing. The fake cancels before it answers, over a connection the
// owner's close cannot sever.
func TestCancellationAfterAHealthyProbeRefusesIt(t *testing.T) {
	transport, fixture := nativeFixture(t, func([]string) string { return nativeArray([]string{"current", "x"}) })
	dial := transport.dial
	transport.dial = func(ctx context.Context, address string) (net.Conn, error) {
		conn, err := dial(ctx, address)
		if err != nil {
			return nil, err
		}
		return unclosableConn{conn}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fixture.mu.Lock()
	healthy := fixture.profileReply
	fixture.profileReply = func() string {
		cancel()
		return healthy()
	}
	fixture.mu.Unlock()
	if err := transport.probeTopology(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("a probe past its cancellation passed", err)
	}
}

// A transport closed after a script's reply but before the operation
// finishes reports the close's cancellation, even once the deadline has
// also passed: the caller's own context never ended, so the cancellation
// is the cause, not the deadline.
func TestCloseAfterTheReplyReportsCancellationNotTheDeadline(t *testing.T) {
	transport, _ := nativeFixture(t, func([]string) string { return nativeArray([]string{"done", "effect"}) })
	installInterleavings(t, &interleavings{finishing: func(bounded context.Context) {
		transport.cancel()
		<-bounded.Done()
		deadline, _ := bounded.Deadline()
		time.Sleep(time.Until(deadline) + time.Millisecond)
	}})
	values, err := transport.executeScript(context.Background(), "return {'done','effect'}", []string{"irv2:{tenant}:probe"}, nil)
	if !errors.Is(err, context.Canceled) || len(values) != 2 {
		t.Fatal("a close after the reply was not reported as its cancellation", values, err)
	}
}
