package organizationhttp_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
)

type impersonationRequestRateAdmitter interface {
	AdmitImpersonationRequest(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

func TestImpersonationRequestSharesRevokeQuotaAndExactDenialAudit(t *testing.T) {
	f := newFixture(t)
	var events []organizationhttp.AdminRateEvent
	limiter, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
		Shared: &budgetBackend{used: make(map[string]uint64)}, Namespace: "organization-test", Key: [32]byte{1},
		Now: func() time.Time { return f.now }, MaximumDuration: time.Second,
		Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
			if _, bounded := ctx.Deadline(); !bounded {
				t.Fatal("impersonation request denial audit lacks admission deadline")
			}
			events = append(events, event)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { limiter.Close() })
	admitter, ok := any(limiter).(impersonationRequestRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit impersonation request")
	}
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/impersonation/request", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	for range 29 {
		if retry, err := limiter.AdmitImpersonationRevoke(t.Context(), facts, "user-a"); err != nil || retry != 0 {
			t.Fatal("revoke exhausted shared quota before actor capacity", retry, err)
		}
	}
	if retry, err := admitter.AdmitImpersonationRequest(t.Context(), facts, "user-a"); err != nil || retry != 0 || len(events) != 0 {
		t.Fatal("impersonation request did not consume final shared token", retry, err)
	}
	if retry, err := admitter.AdmitImpersonationRequest(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
		t.Fatal("impersonation request bypassed exhausted revoke quota", retry, err)
	}
	if len(events) != 1 || events[0].Operation != "identity.impersonation.request" || events[0].Reason != "limited" {
		t.Fatal("impersonation request lost exact denial attribution", events)
	}
	if retry, err := limiter.AdmitImpersonationRevoke(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
		t.Fatal("impersonation request did not debit revoke quota", retry, err)
	}
}

func TestImpersonationRequestUsesCanonicalDebitsAndRejectsInvalidInputs(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(impersonationRequestRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit impersonation request")
	}
	config := f.c.Network
	config.PublicHosts = []string{"public.example"}
	resolver, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	r := request(f, "/v1/impersonation/request", `{}`, true)
	facts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.c.AdminRate.AdmitImpersonationRevoke(t.Context(), facts, "user-a"); err != nil {
		t.Fatal(err)
	}
	original := f.rate.last
	if retry, err := admitter.AdmitImpersonationRequest(t.Context(), facts, "user-a"); err != nil || retry != 0 {
		t.Fatal("impersonation request admission failed", retry, err)
	}
	if original.CommandID == f.rate.last.CommandID || len(f.rate.last.Requests) != 3 {
		t.Fatal("impersonation request reused revoke attempt or split canonical budgets")
	}
	for i, before := range original.Requests {
		after := f.rate.last.Requests[i]
		if before.Key != after.Key || before.Policy.ID() != after.Policy.ID() || before.Policy.Capacity() != after.Policy.Capacity() || before.Policy.Period() != after.Policy.Period() || after.Cost != 1 {
			t.Fatal("impersonation request changed canonical actor, tenant or full-IP debit")
		}
	}
	calls := f.rate.calls
	for _, user := range []identity.UserID{"", "with space", identity.UserID(strings.Repeat("a", 129))} {
		if retry, err := admitter.AdmitImpersonationRequest(t.Context(), facts, user); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != calls {
			t.Fatal("invalid impersonation request actor reached backend", retry, err)
		}
	}
	r.Host = "public.example"
	publicFacts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []identityhttp.NetworkFacts{{}, publicFacts} {
		if retry, err := admitter.AdmitImpersonationRequest(t.Context(), invalid, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != calls {
			t.Fatal("unproven tenant facts reached backend", retry, err)
		}
	}
	if retry, err := admitter.AdmitImpersonationRequest(nil, facts, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != calls {
		t.Fatal("missing request context reached backend", retry, err)
	}
	if _, err := f.c.AdminRate.Admit(t.Context(), facts, "identity.impersonation.request", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || f.rate.calls != calls {
		t.Fatal("generic organization admission broadened to impersonation request")
	}
	if _, err := f.c.AdminRate.AdmitDirectorySync(t.Context(), facts, "identity.impersonation.request", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || f.rate.calls != calls {
		t.Fatal("directory admission broadened to impersonation request")
	}
	if f.denials.Load() != 0 {
		t.Fatal("invalid impersonation request input created denial audit")
	}
	var nilLimiter *organizationhttp.AdminRateLimiter
	for _, limiter := range []*organizationhttp.AdminRateLimiter{nilLimiter, {}, f.c.AdminRate} {
		if limiter == f.c.AdminRate {
			if err := limiter.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if retry, err := any(limiter).(impersonationRequestRateAdmitter).AdmitImpersonationRequest(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != calls {
			t.Fatal("unconfigured or closed impersonation request reached backend", retry, err)
		}
	}
}

func TestImpersonationRequestAuditsFailuresWithoutRetryHint(t *testing.T) {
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
			admitter, ok := any(limiter).(impersonationRequestRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit impersonation request")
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
			facts, err := resolver.Resolve(request(f, "/v1/impersonation/request", `{}`, true))
			if err != nil {
				t.Fatal(err)
			}
			retry, err := admitter.AdmitImpersonationRequest(t.Context(), facts, "user-a")
			if !errors.Is(err, identityhttp.ErrRateUnavailable) || retry != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("impersonation request failed open or leaked diagnostics", retry, err)
			}
			if len(events) != 1 || events[0].Operation != "identity.impersonation.request" || events[0].Reason != wantReason {
				t.Fatal("impersonation request escaped exact mandatory denial audit", events)
			}
		})
	}
}
