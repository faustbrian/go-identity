package organizationhttp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
)

type impersonationApproveRateAdmitter interface {
	AdmitImpersonationApprove(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

func TestImpersonationApproveSharesRequestRevokeQuotaAndExactDenialAudit(t *testing.T) {
	f := newFixture(t)
	var events []organizationhttp.AdminRateEvent
	limiter, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
		Shared: &budgetBackend{used: make(map[string]uint64)}, Namespace: "organization-test", Key: [32]byte{1},
		Now: func() time.Time { return f.now }, MaximumDuration: time.Second,
		Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
			if _, bounded := ctx.Deadline(); !bounded {
				t.Fatal("impersonation approval denial audit lacks admission deadline")
			}
			events = append(events, event)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { limiter.Close() })
	admitter, ok := any(limiter).(impersonationApproveRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit impersonation approve")
	}
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/impersonation/approve", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 29 {
		admit := limiter.AdmitImpersonationRequest
		if i%2 != 0 {
			admit = limiter.AdmitImpersonationRevoke
		}
		if retry, err := admit(t.Context(), facts, "user-a"); err != nil || retry != 0 {
			t.Fatal("request/revoke exhausted shared quota before actor capacity", retry, err)
		}
	}
	if retry, err := admitter.AdmitImpersonationApprove(t.Context(), facts, "user-a"); err != nil || retry != 0 || len(events) != 0 {
		t.Fatal("impersonation approve did not consume final shared token", retry, err)
	}
	if retry, err := admitter.AdmitImpersonationApprove(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
		t.Fatal("impersonation approve bypassed exhausted request/revoke quota", retry, err)
	}
	if len(events) != 1 || events[0].Operation != "identity.impersonation.approve" || events[0].Reason != "limited" {
		t.Fatal("impersonation approve lost exact denial attribution", events)
	}
	if retry, err := limiter.AdmitImpersonationRequest(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
		t.Fatal("impersonation approve did not debit request quota", retry, err)
	}
	if retry, err := limiter.AdmitImpersonationRevoke(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
		t.Fatal("impersonation approve did not debit revoke quota", retry, err)
	}
}
