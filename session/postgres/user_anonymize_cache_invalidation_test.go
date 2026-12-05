package postgres

import (
	"context"
	"errors"
	"math"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestAnonymizedSessionCacheInvalidationStopsAtFirstUnconfirmedTarget(t *testing.T) {
	for _, failAt := range []int{0, 1, 2, -1} {
		cache := &invalidationTestCache{digest: [32]byte{1}, failAt: failAt}
		page := SessionCacheTargetPage{SessionIDs: []string{"session-a", "session-b", "session-c"}}
		confirmed, err := invalidateSessionCachePrefix(t.Context(), cache, cache.digest, "cache-tenant", page)
		wantConfirmed, wantCalls := 3, 3
		if failAt >= 0 {
			wantConfirmed, wantCalls = failAt, failAt+1
		}
		if confirmed != wantConfirmed || len(cache.ids) != wantCalls || !reflect.DeepEqual(cache.ids, page.SessionIDs[:wantCalls]) {
			t.Fatal("invalidation skipped or advanced past an unconfirmed target")
		}
		for _, tenant := range cache.tenants {
			if tenant != "cache-tenant" {
				t.Fatal("invalidation changed the admitted tenant")
			}
		}
		if failAt >= 0 {
			if _, ok := errors.AsType[identity.UnavailableError](err); !ok {
				t.Fatal("failed cache reply must stay unavailable without private diagnostics", err)
			}
		} else if err != nil {
			t.Fatal("confirmed cache invalidation failed", err)
		}
	}
}

func TestAnonymizedSessionCacheInvalidationCancellationDoesNotConfirmUnknownReply(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cache := &invalidationTestCache{digest: [32]byte{1}, failAt: -1, afterCall: cancel}
	confirmed, err := invalidateSessionCachePrefix(ctx, cache, cache.digest, "cache-tenant", SessionCacheTargetPage{SessionIDs: []string{"session-a", "session-b"}})
	if _, ok := errors.AsType[identity.CancelledError](err); !ok || confirmed != 0 || len(cache.ids) != 1 {
		t.Fatal("a reply arriving after cancellation became confirmed progress", err)
	}
}

func TestAnonymizedSessionCacheInvalidationRejectsProjectionDriftBeforeEffect(t *testing.T) {
	cache := &invalidationTestCache{digest: [32]byte{2}, failAt: -1}
	confirmed, err := invalidateSessionCachePrefix(t.Context(), cache, [32]byte{1}, "cache-tenant", SessionCacheTargetPage{SessionIDs: []string{"session-a"}})
	if _, ok := errors.AsType[identity.ConflictError](err); !ok || confirmed != 0 || len(cache.ids) != 0 {
		t.Fatal("a different projection received effects or progress", err)
	}
}

func TestAnonymizedSessionCacheInvalidationStoredProgressRejectsCorruptShape(t *testing.T) {
	digest := [32]byte{1}
	valid := storedSessionCacheInvalidationProgress{projection: digest[:], after: "session-a", revision: 1, count: 1}
	for name, change := range map[string]func(*storedSessionCacheInvalidationProgress){
		"short digest":               func(p *storedSessionCacheInvalidationProgress) { p.projection = []byte{1} },
		"zero revision":              func(p *storedSessionCacheInvalidationProgress) { p.revision = 0 },
		"extra unfinished revision":  func(p *storedSessionCacheInvalidationProgress) { p.revision = 2 },
		"negative count":             func(p *storedSessionCacheInvalidationProgress) { p.count = -1 },
		"invalid cursor":             func(p *storedSessionCacheInvalidationProgress) { p.after = "bad cursor" },
		"cursor without count":       func(p *storedSessionCacheInvalidationProgress) { p.count = 0 },
		"count without cursor":       func(p *storedSessionCacheInvalidationProgress) { p.after = "" },
		"empty unfinished row":       func(p *storedSessionCacheInvalidationProgress) { p.after, p.count = "", 0 },
		"count beyond batch history": func(p *storedSessionCacheInvalidationProgress) { p.count = math.MaxInt64 },
	} {
		t.Run(name, func(t *testing.T) {
			stored := valid
			change(&stored)
			if _, err := stored.checkpoint(digest); err == nil {
				t.Fatal("corrupt cache progress became a usable cursor")
			}
		})
	}
	if _, err := valid.checkpoint([32]byte{2}); err == nil {
		t.Fatal("progress was reused across cache projections")
	}
	empty := storedSessionCacheInvalidationProgress{projection: digest[:], revision: 1, exhausted: true}
	checkpoint, err := empty.checkpoint(digest)
	if err != nil || checkpoint.after != "" || checkpoint.Confirmed != 0 || checkpoint.Revision != 1 || !checkpoint.Exhausted {
		t.Fatal("proved empty target set did not preserve its final checkpoint", err)
	}
}

func TestAnonymizedSessionCacheInvalidationValidatesPublicBoundary(t *testing.T) {
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}
	cache := &invalidationTestCache{digest: [32]byte{1}, failAt: -1}
	if _, err := NewAnonymizedSessionCacheInvalidator(nil, Config{Schema: "session_store", MaximumDuration: time.Second}, contract, 1, cache); err == nil {
		t.Fatal("nil primary admitted")
	}
	var worker *AnonymizedSessionCacheInvalidator
	if _, err := worker.Invalidate(t.Context(), cacheTargetTestScope(), 1); err == nil {
		t.Fatal("zero worker admitted invalidation")
	}
	if _, err := worker.Status(t.Context(), cacheTargetTestScope()); err == nil {
		t.Fatal("zero worker admitted status")
	}
}

type invalidationTestCache struct {
	digest    [32]byte
	failAt    int
	ids       []string
	tenants   []identity.TenantID
	afterCall func()
}

func (c *invalidationTestCache) LifecycleProjectionDigest() ([32]byte, error) { return c.digest, nil }
func (c *invalidationTestCache) Invalidate(_ context.Context, tenant identity.TenantID, id string) error {
	c.ids = append(c.ids, id)
	c.tenants = append(c.tenants, tenant)
	if c.afterCall != nil {
		c.afterCall()
	}
	if len(c.ids)-1 == c.failAt {
		return errors.New("private cache diagnostic")
	}
	return nil
}
