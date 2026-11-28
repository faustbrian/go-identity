package organizationhttp_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
)

type impersonationStartRateAdmitter interface {
	AdmitImpersonationStart(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

func TestImpersonationStartSharesCanonicalLimitsAndExactDenialAudit(t *testing.T) {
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
						t.Fatal("impersonation start denial audit lacks admission deadline")
					}
					events = append(events, event)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { limiter.Close() })
			admitter, ok := any(limiter).(impersonationStartRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit impersonation start")
			}
			resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
			if err != nil {
				t.Fatal(err)
			}
			resolve := func(remoteAddr string) identityhttp.NetworkFacts {
				t.Helper()
				r := request(f, "/v1/impersonation/start", `{}`, true)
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
				admit := limiter.AdmitImpersonationRequest
				if i%2 != 0 {
					admit = limiter.AdmitImpersonationApprove
				}
				if retry, err := admit(t.Context(), attemptFacts, user); err != nil || retry != 0 {
					t.Fatal("request/approve exhausted shared quota before canonical capacity", i, retry, err)
				}
			}
			if retry, err := admitter.AdmitImpersonationStart(t.Context(), facts, "user-a"); err != nil || retry != 0 || len(events) != 0 {
				t.Fatal("impersonation start did not consume final shared token", retry, err)
			}
			if retry, err := admitter.AdmitImpersonationStart(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
				t.Fatal("impersonation start bypassed exhausted shared quota", retry, err)
			}
			if len(events) != 1 || events[0].Operation != "identity.impersonation.start" || events[0].Reason != "limited" {
				t.Fatal("impersonation start lost exact denial attribution", events)
			}
			if retry, err := limiter.AdmitImpersonationRevoke(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
				t.Fatal("impersonation start did not debit revoke quota", retry, err)
			}
		})
	}
}

func TestImpersonationStartUsesFreshCanonicalDebitsAndRejectsInvalidInputs(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(impersonationStartRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit impersonation start")
	}
	config := f.c.Network
	config.PublicHosts = []string{"public.example"}
	resolver, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	r := request(f, "/v1/impersonation/start", `{}`, true)
	facts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.c.AdminRate.AdmitImpersonationRequest(t.Context(), facts, "user-a"); err != nil {
		t.Fatal(err)
	}
	original := f.rate.last
	previousAttempt := original.CommandID
	for range 2 {
		calls := f.rate.calls
		if retry, err := admitter.AdmitImpersonationStart(t.Context(), facts, "user-a"); err != nil || retry != 0 {
			t.Fatal("impersonation start admission failed", retry, err)
		}
		if f.rate.calls != calls+1 || f.rate.last.CommandID == previousAttempt || len(f.rate.last.Requests) != 3 {
			t.Fatal("impersonation start reused attempt, retried backend or split canonical budgets")
		}
		previousAttempt = f.rate.last.CommandID
		for i, before := range original.Requests {
			after := f.rate.last.Requests[i]
			if before.Key != after.Key || before.Policy.ID() != after.Policy.ID() || before.Policy.Capacity() != after.Policy.Capacity() || before.Policy.Period() != after.Policy.Period() || after.Cost != 1 {
				t.Fatal("impersonation start changed canonical actor, tenant or full-IP debit")
			}
		}
	}
	calls := f.rate.calls
	for _, user := range []identity.UserID{"", "with space", identity.UserID(strings.Repeat("a", 129))} {
		if retry, err := admitter.AdmitImpersonationStart(t.Context(), facts, user); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != calls {
			t.Fatal("invalid impersonation start actor reached backend", retry, err)
		}
	}
	r.Host = "public.example"
	publicFacts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []identityhttp.NetworkFacts{{}, publicFacts} {
		if retry, err := admitter.AdmitImpersonationStart(t.Context(), invalid, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != calls {
			t.Fatal("unproven tenant facts reached backend", retry, err)
		}
	}
	if retry, err := admitter.AdmitImpersonationStart(nil, facts, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != calls {
		t.Fatal("missing request context reached backend", retry, err)
	}
	if _, err := f.c.AdminRate.Admit(t.Context(), facts, "identity.impersonation.start", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || f.rate.calls != calls {
		t.Fatal("generic organization admission broadened to impersonation start")
	}
	if _, err := f.c.AdminRate.AdmitDirectorySync(t.Context(), facts, "identity.impersonation.start", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || f.rate.calls != calls {
		t.Fatal("directory admission broadened to impersonation start")
	}
	if f.denials.Load() != 0 {
		t.Fatal("invalid impersonation start input created denial audit")
	}
	var nilLimiter *organizationhttp.AdminRateLimiter
	for _, limiter := range []*organizationhttp.AdminRateLimiter{nilLimiter, {}, f.c.AdminRate} {
		if limiter == f.c.AdminRate {
			if err := limiter.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if retry, err := any(limiter).(impersonationStartRateAdmitter).AdmitImpersonationStart(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != calls {
			t.Fatal("unconfigured or closed impersonation start reached backend", retry, err)
		}
	}
}

func TestImpersonationStartAuditsFailuresWithoutRetryHint(t *testing.T) {
	for _, mode := range []string{"unknown-backend", "failed-audit"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			var events []organizationhttp.AdminRateEvent
			limiter, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
				Shared: f.rate, Namespace: "organization-test", Key: [32]byte{1}, Now: func() time.Time { return f.now }, MaximumDuration: time.Second,
				Denied: func(_ context.Context, event organizationhttp.AdminRateEvent) error {
					events = append(events, event)
					if mode == "failed-audit" {
						return errors.New("private audit diagnostic")
					}
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { limiter.Close() })
			admitter, ok := any(limiter).(impersonationStartRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit impersonation start")
			}
			f.rate.mode = 2
			wantReason := "unavailable"
			if mode == "failed-audit" {
				f.rate.mode, wantReason = 1, "limited"
			}
			resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
			if err != nil {
				t.Fatal(err)
			}
			facts, err := resolver.Resolve(request(f, "/v1/impersonation/start", `{}`, true))
			if err != nil {
				t.Fatal(err)
			}
			retry, err := admitter.AdmitImpersonationStart(t.Context(), facts, "user-a")
			if !errors.Is(err, identityhttp.ErrRateUnavailable) || retry != 0 || strings.Contains(err.Error(), "private") || f.rate.calls != 1 {
				t.Fatal("impersonation start failed open, retried backend or leaked diagnostics", retry, err)
			}
			if len(events) != 1 || events[0].Operation != "identity.impersonation.start" || events[0].Reason != wantReason {
				t.Fatal("impersonation start escaped exact mandatory denial audit", events)
			}
		})
	}
}
