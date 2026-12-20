package hibp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCacheResetClearsProviderDataWithoutClosingClient(t *testing.T) {
	var calls atomic.Int32
	client, _ := checkerFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, "00000000000000000000000000000000000:0\n")
	})
	request := requestFor(t, "synthetic-cache-reset")
	for range 2 {
		if _, err := client.Check(t.Context(), request); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("fixture did not retain the original cached range")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := client.ResetCache(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled reset changed outcome", err)
	}
	if _, err := client.Check(t.Context(), request); err != nil || calls.Load() != 1 {
		t.Fatal("cancelled reset cleared provider cache", err)
	}
	if err := client.ResetCache(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Check(t.Context(), request); err != nil || calls.Load() != 2 {
		t.Fatal("physical reset did not refetch through original provider protocol", err)
	}
	if err := client.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := client.ResetCache(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatal("closed client reset was admitted", err)
	}
}

func TestCacheResetOldFlightCannotPublishIntoNewCache(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started, release := make(chan struct{}), make(chan struct{})
	releaseOld := sync.OnceFunc(func() { close(release) })
	var calls atomic.Int32
	client, _ := checkerFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		fmt.Fprint(w, "00000000000000000000000000000000000:0\n")
	})
	t.Cleanup(releaseOld)
	request := requestFor(t, "synthetic-cache-reset-flight")
	old := make(chan error, 1)
	finished := make(chan struct{})
	go func() { defer close(finished); _, err := client.Check(ctx, request); old <- err }()
	t.Cleanup(func() {
		releaseOld()
		cancel()
		timer := time.NewTimer(time.Second)
		defer timer.Stop()
		select {
		case <-finished:
		case <-timer.C:
			t.Error("old flight caller did not join")
		}
	})
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("old flight did not start")
	}
	if err := client.ResetCache(t.Context()); err != nil {
		releaseOld()
		t.Fatal(err)
	}
	if _, err := client.Check(t.Context(), request); err != nil {
		releaseOld()
		t.Fatal("new namespace could not fetch", err)
	}
	releaseOld()
	select {
	case err := <-old:
		if !errors.Is(err, ErrProviderUnavailable) {
			t.Fatal("old flight remained usable after reset", err)
		}
	case <-ctx.Done():
		t.Fatal("old flight did not terminate")
	}
	if _, err := client.Check(t.Context(), request); err != nil || calls.Load() != 2 {
		t.Fatal("abandoned flight repopulated or displaced current cache", err)
	}
}

type cacheResetClock struct {
	base             *testClock
	calls            atomic.Int32
	entered, release chan struct{}
}

func (c *cacheResetClock) Now() time.Time {
	now := c.base.Now()
	if c.calls.Add(1) == 4 {
		close(c.entered)
		<-c.release
	}
	return now
}

func TestCacheResetCompletedOldFlightCannotReturnCurrentEvidence(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, wall := checkerFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "00000000000000000000000000000000000:0\n")
	})
	barrier := &cacheResetClock{base: wall, entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(barrier.release) })
	t.Cleanup(release)
	client.clock = barrier
	request := requestFor(t, "synthetic-completed-cache-reset")
	result := make(chan error, 1)
	finished := make(chan struct{})
	go func() { defer close(finished); _, err := client.Check(ctx, request); result <- err }()
	t.Cleanup(func() {
		release()
		cancel()
		timer := time.NewTimer(time.Second)
		defer timer.Stop()
		select {
		case <-finished:
		case <-timer.C:
			t.Error("completed old caller did not join")
		}
	})
	select {
	case <-barrier.entered:
	case <-ctx.Done():
		t.Fatal("waiter did not reach post-publication freshness check")
	}
	if err := client.ResetCache(ctx); err != nil {
		release()
		t.Fatal(err)
	}
	release()
	select {
	case err := <-result:
		if !errors.Is(err, ErrProviderUnavailable) {
			t.Fatal("completed old generation returned usable evidence", err)
		}
	case <-ctx.Done():
		t.Fatal("completed old waiter did not terminate")
	}
}
