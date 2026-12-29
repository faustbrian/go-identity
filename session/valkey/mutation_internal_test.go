package sessionvalkey

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

type fixedClock struct{ at time.Time }

func (c fixedClock) Now() time.Time { return c.at }

type panickingClock struct{}

func (panickingClock) Now() time.Time { panic("clock failure") }

// The clock is read as is between years 1 and 9999, and a panic or a year
// outside them reads as the zero time.
func TestCacheNowBounds(t *testing.T) {
	for name, tc := range map[string]struct {
		clock session.IssuerClock
		ok    bool
	}{
		"an ordinary time": {fixedClock{time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)}, true},
		"year 1":           {fixedClock{time.Date(1, 1, 1, 0, 0, 0, 1, time.UTC)}, true},
		"year 9999":        {fixedClock{time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)}, true},
		"year 0":           {fixedClock{time.Date(0, 6, 1, 0, 0, 0, 0, time.UTC)}, false},
		"year 10000":       {fixedClock{time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}, false},
		"a panic":          {panickingClock{}, false},
	} {
		got := (&Cache{clock: tc.clock}).now()
		if tc.ok != !got.IsZero() || tc.ok && !got.Equal(tc.clock.Now()) {
			t.Fatal("a clock reading was misjudged", name, got)
		}
	}
}

// admissibleCache has every dependency begin needs and an address nothing
// listens on.
func admissibleCache(t *testing.T) *Cache {
	t.Helper()
	lifetime, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	secret, err := NewSecret(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &Cache{config: Config{Username: "default", Password: secret, NamespaceKey: secret, Namespace: "mutation", DeploymentEpoch: 1, MaximumDuration: time.Second, CacheTimeout: 100 * time.Millisecond}, codec: new(session.EncryptedCacheCodec), clock: fixedClock{time.Now()}, lifetime: lifetime, stop: stop, sem: make(chan struct{}, 1), address: "127.0.0.1:1"}
}

// begin admits only a cache holding all of its dependencies, and refuses
// each missing one on its own.
func TestBeginRefusesEachMissingDependency(t *testing.T) {
	var missing context.Context
	_, done, err := admissibleCache(t).begin(context.Background())
	if err != nil {
		t.Fatal("a complete cache was refused", err)
	}
	done()
	for name, tc := range map[string]struct {
		cache func(*Cache) *Cache
		ctx   context.Context
	}{
		"no cache":    {func(*Cache) *Cache { return nil }, context.Background()},
		"no context":  {func(c *Cache) *Cache { return c }, missing},
		"no codec":    {func(c *Cache) *Cache { c.codec = nil; return c }, context.Background()},
		"no clock":    {func(c *Cache) *Cache { c.clock = nil; return c }, context.Background()},
		"no lifetime": {func(c *Cache) *Cache { c.lifetime = nil; return c }, context.Background()},
		"no stop":     {func(c *Cache) *Cache { c.stop = nil; return c }, context.Background()},
	} {
		if _, _, err := tc.cache(admissibleCache(t)).begin(tc.ctx); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("begin admitted an incomplete cache", name, err)
		}
	}
}

// Invalidation refuses an unprintable tenant or ID before admission or IO.
func TestInvalidateRefusesEitherBadField(t *testing.T) {
	c := admissibleCache(t)
	for name, tc := range map[string]struct{ tenant, id string }{
		"tenant": {"bad tenant", "session"},
		"id":     {"tenant", "bad id"},
	} {
		if err := c.invalidate(context.Background(), identity.TenantID(tc.tenant), "s", tc.id); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("an invalid invalidation was admitted", name, err)
		}
	}
	if err := c.invalidate(context.Background(), "tenant", "s", "session"); err == nil || errors.Is(err, ErrInvalidInput) {
		t.Fatal("the control did not reach the endpoint", err)
	}
}

// Fill refuses a checkpoint it did not issue before any admission.
func TestFillRefusesAForeignOrEmptyCheckpoint(t *testing.T) {
	c := admissibleCache(t)
	for name, checkpoint := range map[string]Checkpoint{
		"empty":   {},
		"foreign": {state: &checkpointState{owner: admissibleCache(t)}},
	} {
		if ok, err := c.Fill(context.Background(), checkpoint, session.GetResult{}); ok || !errors.Is(err, ErrInvalidInput) {
			t.Fatal("a checkpoint the cache did not issue was filled", name, err)
		}
	}
}
