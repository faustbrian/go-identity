package oauthhttp_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

// w3bRate is a process-local strict backend whose nth admission follows its
// plan: "allow" (the default past the plan), "reject" (a genuine exhausted
// bucket) or "fail" (an unknown outcome).
type w3bRate struct {
	*memory.Store
	plan  []string
	calls int
}

func (*w3bRate) Name() string { return "synthetic-w3b-rate" }

func (r *w3bRate) AdmitStrict(ctx context.Context, request ratelimit.Request) (ratelimit.Decision, error) {
	mode := "allow"
	if r.calls < len(r.plan) {
		mode = r.plan[r.calls]
	}
	r.calls++
	p := request.Policy
	local := func(id string, capacity uint64) ratelimit.Request {
		q := request
		q.Policy, _ = ratelimit.NewPolicy(ratelimit.PolicySpec{ID: id, Revision: p.Revision(), Algorithm: p.Algorithm(), Capacity: capacity, Period: p.Period(), Consistency: ratelimit.ConsistencyProcessLocal})
		return q
	}
	switch mode {
	case "fail":
		return ratelimit.Decision{}, ratelimit.UnknownOutcome(nil)
	case "reject":
		// Exhaust the request's own bucket, so the refusal is the backend's
		// genuine decision for exactly this policy and key.
		q := local(p.ID(), p.Capacity())
		for range p.Capacity() {
			if _, err := r.Store.AdmitStrict(ctx, q); err != nil {
				return ratelimit.Decision{}, err
			}
		}
		return r.Store.AdmitStrict(ctx, q)
	}
	return r.Store.AdmitStrict(ctx, local(p.ID(), p.Capacity()))
}

func w3bAuthRate(t *testing.T, now func() time.Time, plan ...string) (*identityhttp.AuthRateLimiter, *w3bRate) {
	t.Helper()
	store, err := memory.New(memory.Options{MaxKeys: 128, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	backend := &w3bRate{Store: store, plan: plan}
	rate, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: backend, Namespace: "w3b-test", IdentifierKey: [32]byte{3}, Now: now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	return rate, backend
}

// w3bRequireRefusal pins the exact status, JSON error code and Retry-After.
func w3bRequireRefusal(t *testing.T, w *httptest.ResponseRecorder, status int, code, retry string) {
	t.Helper()
	var body struct{ Error string }
	if w.Code != status || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != code || w.Header().Get("Retry-After") != retry {
		t.Fatal("not the pinned refusal", w.Code, w.Body.String(), w.Header().Get("Retry-After"))
	}
}
