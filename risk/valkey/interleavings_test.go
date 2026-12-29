package valkey

import (
	"bytes"
	"context"
	"errors"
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
