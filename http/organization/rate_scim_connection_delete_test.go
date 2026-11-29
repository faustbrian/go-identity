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
	organization "github.com/faustbrian/go-organization"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

type scimConnectionDeleteRateAdmitter interface {
	AdmitSCIMConnectionDelete(context.Context, identityhttp.NetworkFacts, identity.UserID) (organizationhttp.AdminRateResult, error)
}

type scimConnectionDeleteBudget struct {
	budgetBackend
	last  ratelimit.AtomicBatchRequest
	calls int
}

func (b *scimConnectionDeleteBudget) AdmitAtomicStrict(ctx context.Context, r ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	b.last = r
	b.calls++
	return b.budgetBackend.AdmitAtomicStrict(ctx, r)
}

func TestSCIMConnectionDeleteSharesAtomicBudgetsAndExactDenialAudit(t *testing.T) {
	f := newFixture(t)
	backend := &scimConnectionDeleteBudget{budgetBackend: budgetBackend{used: make(map[string]uint64)}}
	var events []organizationhttp.AdminRateEvent
	limiter, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
		Shared: backend, Namespace: "organization-test", Key: [32]byte{1},
		Now: func() time.Time { return f.now }, MaximumDuration: time.Second,
		Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("SCIM connection delete denial audit lacks its admission deadline")
			}
			events = append(events, event)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { limiter.Close() })
	admitter, ok := any(limiter).(scimConnectionDeleteRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit SCIM connection delete")
	}
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/scim/connection-delete", `{}`, true))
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
	if out, err := limiter.AdmitSCIMConnectionUpdate(t.Context(), facts, "user-a"); err != nil || !out.Allowed || out.RetryAfter != 0 {
		t.Fatal("SCIM mapping update did not consume the next shared actor token", out, err)
	}
	assertSharedAttempt(canonical.CommandID, 29)
	previousID := backend.last.CommandID
	if out, err := admitter.AdmitSCIMConnectionDelete(t.Context(), facts, "user-a"); err != nil || !out.Allowed || out.RetryAfter != 0 || len(events) != 0 {
		t.Fatal("SCIM connection delete did not consume the final shared actor token", out, err)
	}
	assertSharedAttempt(previousID, 30)
	previousID = backend.last.CommandID
	if out, err := admitter.AdmitSCIMConnectionDelete(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 2*time.Second {
		t.Fatal("repeated SCIM connection delete bypassed the exhausted shared budget", out, err)
	}
	assertSharedAttempt(previousID, 31)
	if len(events) != 1 || events[0].Operation != "identity.scim.connection-delete" || events[0].Reason != "limited" {
		t.Fatal("SCIM connection delete denial lost exact operation attribution", events)
	}
	if out, err := limiter.AdmitSCIMConnectionCreate(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 2*time.Second {
		t.Fatal("SCIM connection delete did not debit the shared create budget", out, err)
	}
	if out, err := limiter.AdmitSCIMConnectionTokenRevoke(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 2*time.Second {
		t.Fatal("SCIM connection delete did not debit the shared token-revoke budget", out, err)
	}
	if len(events) != 3 || events[1].Operation != "identity.scim.connection-create" || events[1].Reason != "limited" || events[2].Operation != "identity.scim.connection-token-revoke" || events[2].Reason != "limited" {
		t.Fatal("cross-operation denials lost exact SCIM operation attribution", events)
	}
}

func TestSCIMConnectionDeleteRejectsInvalidInputsBeforeBackend(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(scimConnectionDeleteRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit SCIM connection delete")
	}
	config := f.c.Network
	config.PublicHosts = []string{"public.example"}
	resolver, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/scim/connection-delete", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []identity.UserID{"", "with space", identity.UserID(strings.Repeat("a", 129))} {
		if out, err := admitter.AdmitSCIMConnectionDelete(t.Context(), facts, user); !errors.Is(err, identityhttp.ErrInvalidInput) || out != (organizationhttp.AdminRateResult{}) || f.rate.calls != 0 {
			t.Fatal("invalid SCIM connection delete actor reached backend", out, err)
		}
	}
	publicRequest := request(f, "/v1/scim/connection-delete", `{}`, true)
	publicRequest.Host = "public.example"
	publicFacts, err := resolver.Resolve(publicRequest)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []identityhttp.NetworkFacts{{}, publicFacts} {
		if out, err := admitter.AdmitSCIMConnectionDelete(t.Context(), invalid, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || out != (organizationhttp.AdminRateResult{}) || f.rate.calls != 0 {
			t.Fatal("unproven SCIM connection delete tenant facts reached backend", out, err)
		}
	}
	if out, err := admitter.AdmitSCIMConnectionDelete(nil, facts, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || out != (organizationhttp.AdminRateResult{}) || f.rate.calls != 0 {
		t.Fatal("missing SCIM connection delete context reached backend", out, err)
	}
	if _, err := f.c.AdminRate.Admit(t.Context(), facts, organization.Operation("identity.scim.connection-delete"), "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || f.rate.calls != 0 {
		t.Fatal("generic organization admission broadened to SCIM connection delete")
	}
	if _, err := f.c.AdminRate.AdmitDirectorySync(t.Context(), facts, "identity.scim.connection-delete", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || f.rate.calls != 0 {
		t.Fatal("directory admission broadened to SCIM connection delete")
	}
	if f.denials.Load() != 0 {
		t.Fatal("invalid SCIM connection delete input created denial audit")
	}
	var nilLimiter *organizationhttp.AdminRateLimiter
	for _, limiter := range []*organizationhttp.AdminRateLimiter{nilLimiter, {}, f.c.AdminRate} {
		if limiter == f.c.AdminRate {
			if err := limiter.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if out, err := any(limiter).(scimConnectionDeleteRateAdmitter).AdmitSCIMConnectionDelete(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || out != (organizationhttp.AdminRateResult{}) || f.rate.calls != 0 {
			t.Fatal("unconfigured or closed SCIM connection delete owner reached backend", out, err)
		}
	}
}

func TestSCIMConnectionDeleteAuditsUnavailableAndFailsClosed(t *testing.T) {
	for _, mode := range []string{"unknown-backend", "unavailable-backend", "panic-backend", "failed-audit", "panic-audit"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			var events []organizationhttp.AdminRateEvent
			limiter, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
				Shared: f.rate, Namespace: "organization-test", Key: [32]byte{1},
				Now: func() time.Time { return f.now }, MaximumDuration: time.Second,
				Denied: func(_ context.Context, event organizationhttp.AdminRateEvent) error {
					events = append(events, event)
					if mode == "failed-audit" {
						return errors.New("private audit diagnostic")
					}
					if mode == "panic-audit" {
						panic("private audit diagnostic")
					}
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { limiter.Close() })
			admitter, ok := any(limiter).(scimConnectionDeleteRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit SCIM connection delete")
			}
			switch mode {
			case "unknown-backend":
				f.rate.mode = 2
			case "unavailable-backend":
				f.rate.mode = 3
			case "panic-backend":
				f.rate.mode = 4
			default:
				f.rate.mode = 1
			}
			resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
			if err != nil {
				t.Fatal(err)
			}
			facts, err := resolver.Resolve(request(f, "/v1/scim/connection-delete", `{}`, true))
			if err != nil {
				t.Fatal(err)
			}
			out, err := admitter.AdmitSCIMConnectionDelete(t.Context(), facts, "user-a")
			if !errors.Is(err, identityhttp.ErrRateUnavailable) || out != (organizationhttp.AdminRateResult{}) || strings.Contains(err.Error(), "private") {
				t.Fatal("SCIM connection delete failed open or leaked private diagnostics", out, err)
			}
			wantReason := "unavailable"
			if mode == "failed-audit" || mode == "panic-audit" {
				wantReason = "limited"
			}
			if len(events) != 1 || events[0].Operation != "identity.scim.connection-delete" || events[0].Reason != wantReason {
				t.Fatal("SCIM connection delete failure escaped exact mandatory denial auditing", events)
			}
		})
	}
}
