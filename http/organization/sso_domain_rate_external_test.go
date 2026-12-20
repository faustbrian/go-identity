package organizationhttp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
)

func TestSSODomainChallengeDebitsActualSharedAdminBudget(t *testing.T) {
	f := newFixture(t)
	var events []organizationhttp.AdminRateEvent
	limiter, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{Shared: &budgetBackend{used: map[string]uint64{}}, Namespace: "domain-challenge", Key: [32]byte{1}, Now: func() time.Time { return f.now }, MaximumDuration: time.Second, Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
		events = append(events, event)
		return ctx.Err()
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limiter.Close() })
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/sso/domain-challenge", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	for range 30 {
		if retry, err := limiter.AdmitSSODomainChallenge(t.Context(), facts, "identity.sso.domain-challenge", "user-a"); err != nil || retry != 0 {
			t.Fatal("challenge did not use canonical shared capacity", err)
		}
	}
	if retry, err := limiter.AdmitSSODomainChallenge(t.Context(), facts, "identity.sso.domain-challenge", "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second || len(events) != 1 || events[0].Operation != "identity.sso.domain-challenge" {
		t.Fatal("challenge bypassed shared budget or lost denial attribution", err)
	}
	if _, err := limiter.AdmitSSODomainChallenge(t.Context(), facts, "identity.sso.domain-verify", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("provider-rate operation borrowed admin budget", err)
	}
}
