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

type adminPasswordSetRatePort interface {
	AdmitAdminPasswordSet(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

func TestAdminPasswordSetUsesSharedAdministrativeBudget(t *testing.T) {
	f := newFixture(t)
	var events []organizationhttp.AdminRateEvent
	limiter, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{Shared: &budgetBackend{used: make(map[string]uint64)}, Namespace: "organization-test", Key: [32]byte{1}, Now: func() time.Time { return f.now }, MaximumDuration: time.Second, Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
		events = append(events, event)
		return ctx.Err()
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer limiter.Close()
	owner, ok := any(limiter).(adminPasswordSetRatePort)
	if !ok {
		t.Fatal("canonical administrative quota has no password-set profile")
	}
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	r := request(f, "/v1/admin/user-password-set", `{}`, true)
	facts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		if retry, err := owner.AdmitAdminPasswordSet(t.Context(), facts, "actual-admin"); err != nil || retry != 0 {
			t.Fatal("unchanged actor budget denied early", i, err)
		}
	}
	if retry, err := owner.AdmitAdminPasswordSet(t.Context(), facts, "actual-admin"); !errors.Is(err, identityhttp.ErrRateLimited) || retry <= 0 {
		t.Fatal("password-set bypassed shared actor budget", err)
	}
	if len(events) != 1 || string(events[0].Operation) != "identity.admin.user-password-set" || events[0].Reason != "limited" {
		t.Fatal("denial audit lost exact administrative operation")
	}
}
