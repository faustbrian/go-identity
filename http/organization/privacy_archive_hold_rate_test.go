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

type privacyArchiveHoldRateAdmitter interface {
	AdmitPrivacyArchiveHold(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

func TestPrivacyArchiveHoldRateSharesAdministrativeBudgetsAndExactDenialAudit(t *testing.T) {
	for _, operationID := range []string{"identity.privacy-export.hold-place", "identity.privacy-export.hold-release"} {
		t.Run(operationID, func(t *testing.T) {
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
							if _, bounded := ctx.Deadline(); !bounded {
								t.Fatal("archive hold denial audit lacks admission deadline")
							}
							events = append(events, event)
							return nil
						},
					})
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { limiter.Close() })
					admitter, ok := any(limiter).(privacyArchiveHoldRateAdmitter)
					if !ok {
						t.Fatal("shared administrative owner cannot admit privacy archive holds")
					}
					resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
					if err != nil {
						t.Fatal(err)
					}
					resolve := func(remoteAddr string) identityhttp.NetworkFacts {
						t.Helper()
						r := request(f, "/v1/privacy-export/hold/place", `{}`, true)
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
						if retry, err := limiter.AdmitUserStatus(t.Context(), attemptFacts, "identity.admin.user-ban", user); err != nil || retry != 0 {
							t.Fatal("user status exhausted quota before canonical capacity", i, retry, err)
						}
					}
					if retry, err := admitter.AdmitPrivacyArchiveHold(t.Context(), facts, operationID, "user-a"); err != nil || retry != 0 || len(events) != 0 {
						t.Fatal("archive hold did not consume final shared token", retry, err)
					}
					if retry, err := admitter.AdmitPrivacyArchiveHold(t.Context(), facts, operationID, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
						t.Fatal("archive hold bypassed exhausted administrative budget", retry, err)
					}
					if len(events) != 1 || string(events[0].Operation) != operationID || events[0].Reason != "limited" {
						t.Fatal("archive hold denial lost exact attribution", events)
					}
					if retry, err := limiter.AdmitUserStatus(t.Context(), facts, "identity.admin.user-unban", "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
						t.Fatal("archive hold did not debit user-status quota", retry, err)
					}
				})
			}
		})
	}
}

func TestPrivacyArchiveHoldRateUsesFreshCanonicalDebits(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(privacyArchiveHoldRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit privacy archive holds")
	}
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/privacy-export/hold/place", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := f.c.AdminRate.AdmitUserStatus(t.Context(), facts, "identity.admin.user-ban", "user-a"); err != nil || retry != 0 {
		t.Fatal(retry, err)
	}
	canonical := f.rate.last
	previousID := canonical.CommandID
	for _, operationID := range []string{"identity.privacy-export.hold-place", "identity.privacy-export.hold-release"} {
		for range 2 {
			if retry, err := admitter.AdmitPrivacyArchiveHold(t.Context(), facts, operationID, "user-a"); err != nil || retry != 0 {
				t.Fatal("archive hold admission failed", retry, err)
			}
			if f.rate.last.CommandID == "" || f.rate.last.CommandID == previousID || len(f.rate.last.Requests) != 3 {
				t.Fatal("archive hold reused an attempt or split canonical atomic debit")
			}
			previousID = f.rate.last.CommandID
			for i, before := range canonical.Requests {
				after := f.rate.last.Requests[i]
				if before.Key != after.Key || before.Policy.ID() != after.Policy.ID() || before.Policy.Capacity() != after.Policy.Capacity() || before.Policy.Period() != after.Policy.Period() || before.Policy.Consistency() != after.Policy.Consistency() || after.Cost != 1 {
					t.Fatal("archive hold changed canonical actor, tenant or full-IP debit", i)
				}
			}
		}
	}
	if f.rate.calls != 5 || f.denials.Load() != 0 {
		t.Fatal("successful archive hold performed extra admission or denial effects")
	}
}
