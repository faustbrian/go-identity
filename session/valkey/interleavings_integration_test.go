//go:build integration

package sessionvalkey_test

import (
	"context"
	"errors"
	"testing"
	"time"

	cache "github.com/faustbrian/go-identity/session/valkey"
)

// A dial whose socket the operation's abort already claimed is refused: the
// set was closed between the dial and registration, or the socket was closed
// before its deadline could be set. Either way no command runs.
func TestDialRefusesASocketTheAbortClaimed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, clock, request, _, _ := clockCache(t, ctx, "dial-claimed")
	for name, closeSet := range map[string]bool{"closed set": true, "closed socket": false} {
		t.Run(name, func(t *testing.T) {
			cache.InterleaveForTest(t, closeSet, !closeSet, nil)
			clock.script(nil)
			if _, err := c.Checkpoint(ctx, request); !errors.Is(err, cache.ErrUnavailable) {
				t.Fatal("a dial whose socket was claimed by the abort was used", err)
			}
		})
	}
}

// A reply that arrives after the caller canceled is not used. A read is
// unavailable; an invalidation may have applied, so its outcome is unknown.
func TestAReplyAfterCancellationIsNotUsed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, clock, request, _, _ := clockCache(t, ctx, "reply-after-cancel")
	t.Run("read", func(t *testing.T) {
		canceled, stop := context.WithCancel(ctx)
		defer stop()
		cache.InterleaveForTest(t, false, false, stop)
		clock.script(nil)
		if _, err := c.Checkpoint(canceled, request); !errors.Is(err, cache.ErrUnavailable) || errors.Is(err, cache.ErrOutcomeUnknown) {
			t.Fatal("a read reply after cancellation was used", err)
		}
	})
	t.Run("invalidation", func(t *testing.T) {
		canceled, stop := context.WithCancel(ctx)
		defer stop()
		cache.InterleaveForTest(t, false, false, stop)
		if err := c.Invalidate(canceled, request.TenantID, "session-a"); !errors.Is(err, cache.ErrOutcomeUnknown) {
			t.Fatal("an invalidation reply after cancellation was not unknown", err)
		}
	})
}
