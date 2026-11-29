package organizationhttp_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
)

type scimTokenRevokeRateAdmitter interface {
	AdmitSCIMConnectionTokenRevoke(context.Context, identityhttp.NetworkFacts, identity.UserID) (organizationhttp.AdminRateResult, error)
}

func TestSCIMConnectionTokenRevokeSharesCreateBudgetsAndExactDenialAudit(t *testing.T) {
	for _, dimension := range []struct {
		name     string
		capacity int
	}{{"actor", 30}, {"tenant", 100}, {"ip", 60}} {
		t.Run(dimension.name, func(t *testing.T) {
			f := newFixture(t)
			var events []organizationhttp.AdminRateEvent
			limiter, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
				Shared: &budgetBackend{used: make(map[string]uint64)}, Namespace: "organization-test", Key: [32]byte{1},
				Now: func() time.Time { return f.now }, MaximumDuration: time.Second,
				Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
					if _, ok := ctx.Deadline(); !ok {
						t.Fatal("SCIM token revoke denial audit lacks its admission deadline")
					}
					events = append(events, event)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { limiter.Close() })
			admitter, ok := any(limiter).(scimTokenRevokeRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit SCIM connection token revoke")
			}
			resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
			if err != nil {
				t.Fatal(err)
			}
			resolve := func(remoteAddr string) identityhttp.NetworkFacts {
				t.Helper()
				r := request(f, "/v1/scim/connection-token-revoke", `{}`, true)
				r.RemoteAddr = remoteAddr
				facts, err := resolver.Resolve(r)
				if err != nil {
					t.Fatal(err)
				}
				return facts
			}
			facts := resolve("198.51.100.7:54321")
			for i := range dimension.capacity - 1 {
				user, attemptFacts := identity.UserID("user-a"), facts
				if dimension.name != "actor" {
					user = identity.UserID(fmt.Sprintf("user-%d", i))
				}
				if dimension.name == "tenant" {
					attemptFacts = resolve(fmt.Sprintf("198.51.100.%d:54321", i+1))
				}
				if out, err := limiter.AdmitSCIMConnectionCreate(t.Context(), attemptFacts, user); err != nil || !out.Allowed {
					t.Fatal("SCIM create exhausted shared budget before canonical capacity", i, err)
				}
			}
			if out, err := admitter.AdmitSCIMConnectionTokenRevoke(t.Context(), facts, "user-a"); err != nil || !out.Allowed || out.RetryAfter != 0 || len(events) != 0 {
				t.Fatal("SCIM token revoke did not consume final shared create token", out, err)
			}
			if out, err := admitter.AdmitSCIMConnectionTokenRevoke(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 2*time.Second {
				t.Fatal("SCIM token revoke bypassed exhausted shared create budget", out, err)
			}
			if len(events) != 1 || events[0].Operation != "identity.scim.connection-token-revoke" || events[0].Reason != "limited" {
				t.Fatal("SCIM token revoke denial lost exact operation attribution", events)
			}
			if out, err := limiter.AdmitSCIMConnectionCreate(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 2*time.Second {
				t.Fatal("SCIM token revoke did not debit shared create budget", out, err)
			}
			if len(events) != 2 || events[1].Operation != "identity.scim.connection-create" || events[1].Reason != "limited" {
				t.Fatal("shared SCIM create denial lost exact operation attribution", events)
			}
		})
	}
}
