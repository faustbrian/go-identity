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
	organization "github.com/faustbrian/go-organization"
)

type enforcementUpdateRateAdmitter interface {
	AdmitEnforcementUpdate(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

func TestSSOEnforcementUpdateSharesAdministrativeBudgetsAndExactDenialAudit(t *testing.T) {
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
						t.Fatal("enforcement update denial audit lacks admission deadline")
					}
					events = append(events, event)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { limiter.Close() })
			admitter, ok := any(limiter).(enforcementUpdateRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit SSO enforcement update")
			}
			resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
			if err != nil {
				t.Fatal(err)
			}
			resolve := func(remoteAddr string) identityhttp.NetworkFacts {
				t.Helper()
				r := request(f, "/v1/sso/enforcement/update", `{}`, true)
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
				if retry, err := limiter.AdmitProviderUpdate(t.Context(), attemptFacts, "identity.sso.provider.update", user); err != nil || retry != 0 {
					t.Fatal("provider update exhausted quota before canonical capacity", i, retry, err)
				}
			}
			if retry, err := admitter.AdmitEnforcementUpdate(t.Context(), facts, "identity.sso.enforcement.update", "user-a"); err != nil || retry != 0 || len(events) != 0 {
				t.Fatal("enforcement update did not consume final shared token", retry, err)
			}
			if retry, err := admitter.AdmitEnforcementUpdate(t.Context(), facts, "identity.sso.enforcement.update", "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
				t.Fatal("enforcement update bypassed exhausted administrative budget", retry, err)
			}
			if len(events) != 1 || events[0].Operation != "identity.sso.enforcement.update" || events[0].Reason != "limited" {
				t.Fatal("enforcement update denial lost exact attribution", events)
			}
			if retry, err := limiter.AdmitProviderUpdate(t.Context(), facts, "identity.sso.provider.update", "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
				t.Fatal("enforcement update did not debit provider update quota", retry, err)
			}
			if len(events) != 2 || events[1].Operation != "identity.sso.provider.update" || events[1].Reason != "limited" {
				t.Fatal("enforcement update changed provider update denial attribution", events)
			}
		})
	}
}

func TestSSOEnforcementUpdateUsesFreshCanonicalDebits(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(enforcementUpdateRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit SSO enforcement update")
	}
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/sso/enforcement/update", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := f.c.AdminRate.AdmitProviderUpdate(t.Context(), facts, "identity.sso.provider.update", "user-a"); err != nil || retry != 0 {
		t.Fatal(retry, err)
	}
	canonical := f.rate.last
	previousID := canonical.CommandID
	for range 2 {
		if retry, err := admitter.AdmitEnforcementUpdate(t.Context(), facts, "identity.sso.enforcement.update", "user-a"); err != nil || retry != 0 {
			t.Fatal("enforcement update admission failed", retry, err)
		}
		if f.rate.last.CommandID == "" || f.rate.last.CommandID == previousID || len(f.rate.last.Requests) != 3 {
			t.Fatal("enforcement update reused an attempt or split canonical atomic debit")
		}
		previousID = f.rate.last.CommandID
		for i, before := range canonical.Requests {
			after := f.rate.last.Requests[i]
			if before.Key != after.Key || before.Policy.ID() != after.Policy.ID() || before.Policy.Capacity() != after.Policy.Capacity() || before.Policy.Period() != after.Policy.Period() || before.Policy.Consistency() != after.Policy.Consistency() || after.Cost != 1 {
				t.Fatal("enforcement update changed canonical actor, tenant or full-IP debit", i)
			}
		}
	}
	if f.rate.calls != 3 || f.denials.Load() != 0 {
		t.Fatal("successful enforcement update performed extra admission or denial effects")
	}
}

func TestSSOEnforcementUpdateRejectsInvalidInputsAndMixedProfilesBeforeStorage(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(enforcementUpdateRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit SSO enforcement update")
	}
	config := f.c.Network
	config.PublicHosts = []string{"public.example"}
	resolver, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	r := request(f, "/v1/sso/enforcement/update", `{}`, true)
	facts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, operationID := range []string{"", "identity.sso.enforcement-update", "identity.sso.enforcement.Update", "identity.sso.enforcement.update ", "identity.sso.provider.update", "identity.sso.provider.disable", "identity.sso.enforcement.get", "identity.sso.provider.enable", "identity.sso.provider.delete", "identity.sso.directory-sync-start", "identity.admin.user-ban"} {
		if retry, err := admitter.AdmitEnforcementUpdate(t.Context(), facts, operationID, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unsupported operation reached enforcement update storage", operationID, retry, err)
		}
	}
	for _, user := range []identity.UserID{"", "with space", identity.UserID(strings.Repeat("a", 129))} {
		if retry, err := admitter.AdmitEnforcementUpdate(t.Context(), facts, "identity.sso.enforcement.update", user); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("invalid enforcement update actor reached storage", retry, err)
		}
	}
	r.TLS = nil
	plaintextFacts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	publicRequest := request(f, "/v1/sso/enforcement/update", `{}`, true)
	publicRequest.Host = "public.example"
	publicFacts, err := resolver.Resolve(publicRequest)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []identityhttp.NetworkFacts{{}, publicFacts, plaintextFacts} {
		if retry, err := admitter.AdmitEnforcementUpdate(t.Context(), invalid, "identity.sso.enforcement.update", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unproven HTTPS tenant facts reached enforcement update storage", retry, err)
		}
	}
	if retry, err := admitter.AdmitEnforcementUpdate(nil, facts, "identity.sso.enforcement.update", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
		t.Fatal("missing enforcement update context reached storage", retry, err)
	}
	if _, err := f.c.AdminRate.Admit(t.Context(), facts, organization.Operation("identity.sso.enforcement.update"), "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || f.rate.calls != 0 {
		t.Fatal("generic organization admission broadened to enforcement update")
	}
	for _, other := range []func(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error){f.c.AdminRate.AdmitProviderUpdate, f.c.AdminRate.AdmitProviderDisable, f.c.AdminRate.AdmitDirectorySync, f.c.AdminRate.AdmitUserStatus, f.c.AdminRate.AdmitSessionAdministration} {
		if retry, err := other(t.Context(), facts, "identity.sso.enforcement.update", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unrelated administrative method accepted enforcement update", retry, err)
		}
	}
	var nilLimiter *organizationhttp.AdminRateLimiter
	for _, limiter := range []*organizationhttp.AdminRateLimiter{nilLimiter, {}, f.c.AdminRate} {
		if limiter == f.c.AdminRate {
			if err := limiter.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if retry, err := any(limiter).(enforcementUpdateRateAdmitter).AdmitEnforcementUpdate(t.Context(), facts, "identity.sso.enforcement.update", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unconfigured or closed enforcement update owner reached storage", retry, err)
		}
	}
	if f.denials.Load() != 0 {
		t.Fatal("invalid enforcement update admission created denial audit")
	}
}

func TestSSOEnforcementUpdateAuditsFailuresAndFailsClosed(t *testing.T) {
	for _, mode := range []string{"unknown-backend", "unavailable-backend", "panic-backend", "failed-audit", "panic-audit"} {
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
			admitter, ok := any(limiter).(enforcementUpdateRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit SSO enforcement update")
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
			facts, err := resolver.Resolve(request(f, "/v1/sso/enforcement/update", `{}`, true))
			if err != nil {
				t.Fatal(err)
			}
			retry, err := admitter.AdmitEnforcementUpdate(t.Context(), facts, "identity.sso.enforcement.update", "user-a")
			if !errors.Is(err, identityhttp.ErrRateUnavailable) || retry != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("enforcement update failed open or leaked diagnostics", retry, err)
			}
			wantReason := "unavailable"
			if mode == "failed-audit" || mode == "panic-audit" {
				wantReason = "limited"
			}
			if len(events) != 1 || events[0].Operation != "identity.sso.enforcement.update" || events[0].Reason != wantReason || f.rate.calls != 1 {
				t.Fatal("enforcement update omitted exact synchronous denial audit or repeated storage effects", events)
			}
		})
	}
}

// The own recovery-exclusion read is charged to the same shared administrative
// budget as the update, and only those two enforcement operations are admitted.
func TestSSOEnforcementRecoveryExclusionReadSharesTheAdminBudget(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(enforcementUpdateRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit SSO enforcement reads")
	}
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/sso/enforcement/recovery-exclusion", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := f.c.AdminRate.AdmitProviderUpdate(t.Context(), facts, "identity.sso.provider.update", "user-a"); err != nil || retry != 0 {
		t.Fatal(retry, err)
	}
	canonical := f.rate.last
	if retry, err := admitter.AdmitEnforcementUpdate(t.Context(), facts, "identity.sso.enforcement.recovery-exclusion", "user-a"); err != nil || retry != 0 {
		t.Fatal("the own-exclusion read was not admitted", retry, err)
	}
	if len(f.rate.last.Requests) != len(canonical.Requests) {
		t.Fatal("the own-exclusion read split the shared administrative debit")
	}
	for i, before := range canonical.Requests {
		if after := f.rate.last.Requests[i]; before.Key != after.Key || before.Policy.ID() != after.Policy.ID() || after.Cost != 1 {
			t.Fatal("the own-exclusion read used another budget", i)
		}
	}
	if _, err := admitter.AdmitEnforcementUpdate(t.Context(), facts, "identity.sso.provider.get", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an unrelated operation was admitted as an enforcement operation", err)
	}
}
