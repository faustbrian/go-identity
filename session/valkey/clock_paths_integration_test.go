//go:build integration

package sessionvalkey_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	cache "github.com/faustbrian/go-identity/session/valkey"
)

// scriptedClock reads the fixture clock but lets a test replace the sample of
// a given call, counted from the last reset, so each clock-dependent check in
// the cache can be reached deterministically.
type scriptedClock struct {
	base  *trustedClock
	mu    sync.Mutex
	calls int
	at    map[int]func(time.Time) time.Time
	trace []int
}

func (c *scriptedClock) Now() time.Time {
	c.mu.Lock()
	c.calls++
	f := c.at[c.calls]
	c.mu.Unlock()
	now := c.base.Now()
	if f != nil {
		return f(now)
	}
	return now
}

func (c *scriptedClock) script(at map[int]func(time.Time) time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls, c.at = 0, at
}

func (c *scriptedClock) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// clockCache builds a real TLS cache over the native primary fixture with a
// scripted clock and a fresh namespace.
func clockCache(t *testing.T, ctx context.Context, namespace string) (*cache.Cache, *scriptedClock, session.GetRequest, *session.EncryptedCacheCodec, session.DigestKey) {
	t.Helper()
	c, clock, request, codec, key, _ := clockCaches(t, ctx, namespace)
	return c, clock, request, codec, key
}

// clockCaches is clockCache that also returns a constructor for further
// caches over the same fixture, namespace and clock, with config changes.
func clockCaches(t *testing.T, ctx context.Context, namespace string) (*cache.Cache, *scriptedClock, session.GetRequest, *session.EncryptedCacheCodec, session.DigestKey, func(func(*cache.Config)) *cache.Cache) {
	t.Helper()
	_, _, codec, request, base, key, _ := primaryFixture(t, ctx)
	ca, err := os.ReadFile(os.Getenv("VALKEY_TLS_CA_FILE"))
	if err != nil {
		t.Fatal("explicit TLS CA required")
	}
	password, err := os.ReadFile(os.Getenv("VALKEY_TLS_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("explicit TLS password required")
	}
	secret, err := cache.NewSecret(password)
	if err != nil {
		t.Fatal(err)
	}
	namespaceKey, err := cache.NewSecret(bytes.Repeat([]byte{77}, 32))
	if err != nil {
		t.Fatal(err)
	}
	clock := &scriptedClock{base: base}
	config := cache.Config{Profile: "positive-cache", Topology: "standalone", Endpoint: os.Getenv("VALKEY_TLS_ENDPOINT"), Username: "default", Password: secret, Namespace: namespace, NamespaceKey: namespaceKey, TrustPEM: ca, DeploymentEpoch: 1, LookupKeys: []session.DigestKey{key}, MaximumDuration: 2 * time.Second, CacheTimeout: 300 * time.Millisecond, MaximumConcurrent: 4, MaximumScopes: 8, MaximumPayloadBytes: 32768}
	build := func(change func(*cache.Config)) *cache.Cache {
		t.Helper()
		changed := config
		change(&changed)
		c, err := cache.New(ctx, changed, codec, clock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	return build(func(*cache.Config) {}), clock, request, codec, key, build
}

// Clock samples counted from a Get with a cache-side checkpoint: 1 and 2
// bracket the checkpoint read, 3 dates the result, 4 to 6 belong to the fill,
// and 7 is the final re-validation.
const (
	getResultCall   = 3
	getFillLastCall = 6
	getFinalCall    = 7
)

func zeroTime(time.Time) time.Time  { return time.Time{} }
func farFuture(time.Time) time.Time { return time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }
func later(d time.Duration) func(time.Time) time.Time {
	return func(now time.Time) time.Time { return now.Add(d) }
}

// Every clock-dependent check of Get fails closed: an invalid sample, a
// result no longer valid when dated or re-validated, a clock that runs
// backwards, and a caller that cancels while the fill runs.
func TestGetFailsClosedOnEveryClockCheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, clock, request, _, _ := clockCache(t, ctx, "clock-get")
	for name, tc := range map[string]struct {
		at   map[int]func(time.Time) time.Time
		want error
	}{
		"result dated with an invalid sample":   {map[int]func(time.Time) time.Time{getResultCall: farFuture}, cache.ErrUnavailable},
		"result already expired when dated":     {map[int]func(time.Time) time.Time{getResultCall: later(time.Hour)}, session.ErrUnauthenticated},
		"final sample invalid":                  {map[int]func(time.Time) time.Time{getFinalCall: zeroTime}, cache.ErrUnavailable},
		"final sample runs backwards":           {map[int]func(time.Time) time.Time{getFinalCall: later(-time.Hour)}, cache.ErrUnavailable},
		"result expired at the final sample":    {map[int]func(time.Time) time.Time{getFinalCall: later(time.Hour)}, session.ErrUnauthenticated},
		"checkpoint read with an invalid start": {map[int]func(time.Time) time.Time{1: zeroTime}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			clock.script(tc.at)
			got, err := c.Get(ctx, request)
			if tc.want == nil {
				// Without a cache checkpoint the primary result still stands.
				if err != nil || !got.Authenticated {
					t.Fatal("a failed checkpoint withheld the primary result", err)
				}
				return
			}
			if !errors.Is(err, tc.want) || got.Authenticated {
				t.Fatal("a clock check failed open", name, err)
			}
		})
	}
	t.Run("caller cancels while the fill runs", func(t *testing.T) {
		canceled, stop := context.WithCancel(ctx)
		defer stop()
		clock.script(map[int]func(time.Time) time.Time{getFillLastCall: func(now time.Time) time.Time { stop(); return now }})
		if got, err := c.Get(canceled, request); !errors.Is(err, cache.ErrUnavailable) || got.Authenticated {
			t.Fatal("a cancellation during the fill granted the result", err)
		}
	})
}

// Checkpoint refuses an invalid tenant or credential, a start sample that is
// invalid, and a clock that ran backwards across the read.
func TestCheckpointFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, clock, request, _, _ := clockCache(t, ctx, "clock-checkpoint")
	foreign := request
	foreign.TenantID = "tenant with spaces"
	if _, err := c.Checkpoint(ctx, foreign); !errors.Is(err, cache.ErrInvalidInput) {
		t.Fatal("an invalid tenant was checkpointed", err)
	}
	blank := request
	blank.Credential = session.Credential{}
	if _, err := c.Checkpoint(ctx, blank); !errors.Is(err, cache.ErrInvalidInput) {
		t.Fatal("a credential without a digest was checkpointed", err)
	}
	clock.script(map[int]func(time.Time) time.Time{1: zeroTime})
	if _, err := c.Checkpoint(ctx, request); !errors.Is(err, cache.ErrUnavailable) {
		t.Fatal("a checkpoint started on an invalid sample", err)
	}
	clock.script(map[int]func(time.Time) time.Time{2: later(-time.Hour)})
	if _, err := c.Checkpoint(ctx, request); !errors.Is(err, cache.ErrUnavailable) {
		t.Fatal("a checkpoint survived a clock running backwards", err)
	}
	if err := c.Invalidate(ctx, "tenant with spaces", "session-a"); !errors.Is(err, cache.ErrInvalidInput) {
		t.Fatal("an invalid tenant was invalidated", err)
	}
}

// Fill refuses every result it cannot seal for exactly this checkpoint and
// every clock sample that would let a stale or out-of-order fill land.
func TestFillFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, clock, request, _, _ := clockCache(t, ctx, "clock-fill")
	clock.script(nil)
	result, err := c.Get(ctx, request)
	if err != nil || !result.Authenticated {
		t.Fatal("fixture admission", err)
	}
	checkpoint := func(r session.GetRequest) cache.Checkpoint {
		t.Helper()
		clock.script(nil)
		cp, err := c.Checkpoint(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		clock.script(nil)
		return cp
	}
	otherTenant := request
	otherTenant.TenantID = "tenant-b"
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	otherCredential := request
	if otherCredential.Credential, err = session.NewCredential(session.CredentialBearer, token); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		request session.GetRequest
		at      map[int]func(time.Time) time.Time
		want    error
	}{
		"invalid first sample":           {request, map[int]func(time.Time) time.Time{1: zeroTime}, cache.ErrUnavailable},
		"first sample before checkpoint": {request, map[int]func(time.Time) time.Time{1: later(-time.Hour)}, cache.ErrInvalidInput},
		"result of another tenant":       {otherTenant, nil, cache.ErrInvalidInput},
		"credential not in checkpoint":   {otherCredential, nil, cache.ErrInvalidInput},
		"invalid sample after sealing":   {request, map[int]func(time.Time) time.Time{2: zeroTime}, cache.ErrUnavailable},
		"sample after sealing too late":  {request, map[int]func(time.Time) time.Time{2: later(time.Hour)}, cache.ErrInvalidInput},
		"under a millisecond left":       {request, map[int]func(time.Time) time.Time{2: func(time.Time) time.Time { return result.ValidUntil().Add(-500 * time.Microsecond) }}, cache.ErrInvalidInput},
		"final sample runs backwards":    {request, map[int]func(time.Time) time.Time{3: later(-time.Hour)}, cache.ErrUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			cp := checkpoint(tc.request)
			clock.script(tc.at)
			filled, err := c.Fill(ctx, cp, result)
			if filled || !errors.Is(err, tc.want) {
				t.Fatal("a fill failed open", name, filled, err)
			}
		})
	}
	t.Run("caller cancels before sealing", func(t *testing.T) {
		cp := checkpoint(request)
		canceled, stop := context.WithCancel(ctx)
		defer stop()
		clock.script(map[int]func(time.Time) time.Time{1: func(now time.Time) time.Time { stop(); return now }})
		if filled, err := c.Fill(canceled, cp, result); filled || !errors.Is(err, cache.ErrUnavailable) {
			t.Fatal("a fill sealed for a canceled caller", filled, err)
		}
	})
	t.Run("caller cancels before the fill script", func(t *testing.T) {
		cp := checkpoint(request)
		canceled, stop := context.WithCancel(ctx)
		defer stop()
		clock.script(map[int]func(time.Time) time.Time{2: func(now time.Time) time.Time { stop(); return now }})
		if filled, err := c.Fill(canceled, cp, result); filled || !errors.Is(err, cache.ErrUnavailable) {
			t.Fatal("a canceled fill reported success", filled, err)
		}
	})
}

// A Cache refuses work after Close, and an operation that cannot take an
// admission slot before its deadline is unavailable.
func TestCacheRefusesWorkWhenClosedOrSaturated(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, clock, request, _, _ := clockCache(t, ctx, "clock-saturated")
	hold, held := make(chan struct{}), make(chan struct{})
	var once sync.Once
	park := func(now time.Time) time.Time {
		once.Do(func() { close(held) })
		<-hold
		return now
	}
	// Each of the four checkpoints parks on its first clock sample while
	// holding one of MaximumConcurrent's four admission slots.
	slots := 4
	clock.script(map[int]func(time.Time) time.Time{1: park, 2: park, 3: park, 4: park})
	parked := make(chan struct{})
	for range slots {
		go func() { _, _ = c.Checkpoint(ctx, request); parked <- struct{}{} }()
	}
	<-held
	deadline := time.Now().Add(2 * time.Second)
	for !cache.ActiveSlotsForTest(c, slots) {
		if time.Now().After(deadline) {
			t.Fatal("the parked checkpoints never held every admission slot")
		}
		time.Sleep(time.Millisecond)
	}
	short, stop := context.WithTimeout(ctx, 50*time.Millisecond)
	defer stop()
	if _, err := c.Checkpoint(short, request); !errors.Is(err, cache.ErrUnavailable) {
		t.Fatal("a saturated cache admitted work", err)
	}
	close(hold)
	for range slots {
		<-parked
	}
	clock.script(nil)
	result, err := c.Get(ctx, request)
	if err != nil || !result.Authenticated {
		t.Fatal("fixture admission", err)
	}
	cp, err := c.Checkpoint(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if _, err := c.Checkpoint(ctx, request); !errors.Is(err, cache.ErrUnavailable) {
		t.Fatal("a closed cache admitted work", err)
	}
	if filled, err := c.Fill(ctx, cp, result); filled || !errors.Is(err, cache.ErrUnavailable) {
		t.Fatal("a closed cache filled", filled, err)
	}
}

// A sealed result larger than the configured payload bound is never filled.
func TestPayloadBoundsRefuseOversizedEntries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, clock, request, _, _, build := clockCaches(t, ctx, "clock-payload")
	small := build(func(config *cache.Config) { config.MaximumPayloadBytes = 256 })
	clock.script(nil)
	// Checkpoint before any entry exists, then admit through the
	// large-bound cache.
	cp, err := small.Checkpoint(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	result, err := c.Get(ctx, request)
	if err != nil || !result.Authenticated {
		t.Fatal("fixture admission", err)
	}
	if filled, err := small.Fill(ctx, cp, result); filled || !errors.Is(err, cache.ErrInvalidInput) {
		t.Fatal("an oversized sealed result was filled", filled, err)
	}
}

// A fill or invalidation the script refuses before any write, here because
// the endpoint stopped being a primary after construction, is a definite
// failure, not an unknown outcome. It demotes the shared fixture, so it needs
// exclusive use of it: the valkey-tls shard must keep running its modules,
// and this package's tests, one at a time.
func TestAPreWriteRefusalIsADefiniteFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, clock, request, _, _ := clockCache(t, ctx, "pre-write-refusal")
	control, err := newFixtureControl()
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	restore := func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := control.Do(bounded, control.B().Replicaof().No().One().Build()).Error(); err != nil {
			t.Error("fixture could not be restored as a primary", err)
		}
	}
	// Demote the primary to a replica of an address that serves nothing.
	if err := control.Do(ctx, control.B().Replicaof().Host("127.0.0.1").Port(1).Build()).Error(); err != nil {
		t.Fatal("fixture refused REPLICAOF", err)
	}
	defer restore()
	clock.script(nil)
	if err := c.Invalidate(ctx, request.TenantID, "session-a"); !errors.Is(err, cache.ErrUnavailable) || errors.Is(err, cache.ErrOutcomeUnknown) {
		t.Fatal("a pre-write refusal was reported as an unknown outcome", err)
	}
}
