package organizationhttp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

type scimConnectionUpdateRateAdmitter interface {
	AdmitSCIMConnectionUpdate(context.Context, identityhttp.NetworkFacts, identity.UserID) (organizationhttp.AdminRateResult, error)
}

type scimConnectionUpdateBudget struct {
	budgetBackend
	last  ratelimit.AtomicBatchRequest
	calls int
}

func (b *scimConnectionUpdateBudget) AdmitAtomicStrict(ctx context.Context, r ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	b.last = r
	b.calls++
	return b.budgetBackend.AdmitAtomicStrict(ctx, r)
}

func TestSCIMConnectionUpdateSharesAtomicBudgetsAndExactDenialAudit(t *testing.T) {
	f := newFixture(t)
	backend := &scimConnectionUpdateBudget{budgetBackend: budgetBackend{used: make(map[string]uint64)}}
	var events []organizationhttp.AdminRateEvent
	limiter, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
		Shared: backend, Namespace: "organization-test", Key: [32]byte{1},
		Now: func() time.Time { return f.now }, MaximumDuration: time.Second,
		Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("SCIM connection update denial audit lacks its admission deadline")
			}
			events = append(events, event)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { limiter.Close() })
	admitter, ok := any(limiter).(scimConnectionUpdateRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit SCIM connection update")
	}
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/scim/connection-update", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	for range 28 {
		if out, err := limiter.AdmitSCIMConnectionCreate(t.Context(), facts, "user-a"); err != nil || !out.Allowed {
			t.Fatal("SCIM create exhausted the shared actor budget before capacity", out, err)
		}
	}
	canonical := backend.last
	if len(canonical.Requests) != 3 {
		t.Fatal("SCIM create did not use one three-bucket atomic batch")
	}
	assertSharedAttempt := func(previousID string, wantCalls int) {
		t.Helper()
		if backend.calls != wantCalls || backend.last.CommandID == "" || backend.last.CommandID == previousID {
			t.Fatal("SCIM attempt did not make one fresh atomic debit", backend.calls)
		}
		if len(backend.last.Requests) != len(canonical.Requests) {
			t.Fatal("SCIM attempt split the canonical atomic batch")
		}
		for i, before := range canonical.Requests {
			after := backend.last.Requests[i]
			if before.Key != after.Key || before.Policy.ID() != after.Policy.ID() || before.Policy.Capacity() != after.Policy.Capacity() || before.Policy.Period() != after.Policy.Period() || before.Policy.Consistency() != after.Policy.Consistency() || after.Cost != 1 || !before.Now.Equal(after.Now) {
				t.Fatal("SCIM operation changed canonical shared actor, tenant or IP budget", i)
			}
		}
	}
	if out, err := limiter.AdmitSCIMConnectionTokenRevoke(t.Context(), facts, "user-a"); err != nil || !out.Allowed || out.RetryAfter != 0 {
		t.Fatal("SCIM token revoke did not consume the next shared actor token", out, err)
	}
	assertSharedAttempt(canonical.CommandID, 29)
	previousID := backend.last.CommandID
	if out, err := admitter.AdmitSCIMConnectionUpdate(t.Context(), facts, "user-a"); err != nil || !out.Allowed || out.RetryAfter != 0 || len(events) != 0 {
		t.Fatal("SCIM connection update did not consume the final shared actor token", out, err)
	}
	assertSharedAttempt(previousID, 30)
	previousID = backend.last.CommandID
	if out, err := admitter.AdmitSCIMConnectionUpdate(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 2*time.Second {
		t.Fatal("repeated SCIM connection update bypassed the exhausted shared budget", out, err)
	}
	assertSharedAttempt(previousID, 31)
	if len(events) != 1 || events[0].Operation != "identity.scim.connection-update" || events[0].Reason != "limited" {
		t.Fatal("SCIM connection update denial lost exact operation attribution", events)
	}
	if out, err := limiter.AdmitSCIMConnectionCreate(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 2*time.Second {
		t.Fatal("SCIM connection update did not debit the shared create budget", out, err)
	}
	if out, err := limiter.AdmitSCIMConnectionTokenRevoke(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 2*time.Second {
		t.Fatal("SCIM connection update did not debit the shared token-revoke budget", out, err)
	}
	if len(events) != 3 || events[1].Operation != "identity.scim.connection-create" || events[1].Reason != "limited" || events[2].Operation != "identity.scim.connection-token-revoke" || events[2].Reason != "limited" {
		t.Fatal("cross-operation denials lost exact SCIM operation attribution", events)
	}
}
