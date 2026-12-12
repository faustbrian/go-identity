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

type providerRegisterSAMLRateAdmitter interface {
	AdmitProviderRegisterSAML(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

func TestSSOProviderRegisterSAMLSharesAdministrativeBudgetsAndExactDenialAudit(t *testing.T) {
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
						t.Fatal("provider SAML registration denial audit lacks admission deadline")
					}
					events = append(events, event)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { limiter.Close() })
			admitter, ok := any(limiter).(providerRegisterSAMLRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit SSO provider SAML registration")
			}
			resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
			if err != nil {
				t.Fatal(err)
			}
			resolve := func(remoteAddr string) identityhttp.NetworkFacts {
				t.Helper()
				r := request(f, "/v1/sso/provider/register-saml", `{}`, true)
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
				if retry, err := limiter.AdmitProviderRegisterOIDC(t.Context(), attemptFacts, "identity.sso.provider.register-oidc", user); err != nil || retry != 0 {
					t.Fatal("OIDC registration exhausted quota before canonical capacity", i, retry, err)
				}
			}
			if retry, err := admitter.AdmitProviderRegisterSAML(t.Context(), facts, "identity.sso.provider.register-saml", "user-a"); err != nil || retry != 0 || len(events) != 0 {
				t.Fatal("provider SAML registration did not consume final shared token", retry, err)
			}
			if retry, err := admitter.AdmitProviderRegisterSAML(t.Context(), facts, "identity.sso.provider.register-saml", "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
				t.Fatal("provider SAML registration bypassed exhausted administrative budget", retry, err)
			}
			if len(events) != 1 || events[0].Operation != "identity.sso.provider.register-saml" || events[0].Reason != "limited" {
				t.Fatal("provider SAML registration denial lost exact attribution", events)
			}
			for i, neighbor := range []struct {
				operation string
				admit     func(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
			}{
				{"identity.sso.provider.register-oidc", limiter.AdmitProviderRegisterOIDC},
				{"identity.sso.provider.register-oauth", limiter.AdmitProviderRegisterOAuth},
				{"identity.sso.provider.disable", limiter.AdmitProviderDisable},
				{"identity.sso.provider.enable", limiter.AdmitProviderEnable},
				{"identity.sso.provider.update", limiter.AdmitProviderUpdate},
			} {
				if retry, err := neighbor.admit(t.Context(), facts, neighbor.operation, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
					t.Fatal("provider SAML registration did not debit neighboring provider quota", neighbor.operation, retry, err)
				}
				if len(events) != i+2 || string(events[i+1].Operation) != neighbor.operation || events[i+1].Reason != "limited" {
					t.Fatal("provider SAML registration changed neighboring denial attribution", events)
				}
			}
		})
	}
}

func TestSSOProviderRegisterSAMLUsesFreshCanonicalDebits(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(providerRegisterSAMLRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit SSO provider SAML registration")
	}
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/sso/provider/register-saml", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := f.c.AdminRate.AdmitProviderRegisterOIDC(t.Context(), facts, "identity.sso.provider.register-oidc", "user-a"); err != nil || retry != 0 {
		t.Fatal(retry, err)
	}
	canonical := f.rate.last
	previousID := canonical.CommandID
	for range 2 {
		if retry, err := admitter.AdmitProviderRegisterSAML(t.Context(), facts, "identity.sso.provider.register-saml", "user-a"); err != nil || retry != 0 {
			t.Fatal("provider SAML registration admission failed", retry, err)
		}
		if f.rate.last.CommandID == "" || f.rate.last.CommandID == previousID || len(f.rate.last.Requests) != 3 {
			t.Fatal("provider SAML registration reused an attempt or split canonical atomic debit")
		}
		previousID = f.rate.last.CommandID
		for i, before := range canonical.Requests {
			after := f.rate.last.Requests[i]
			if before.Key != after.Key || before.Policy.ID() != after.Policy.ID() || before.Policy.Capacity() != after.Policy.Capacity() || before.Policy.Period() != after.Policy.Period() || before.Policy.Consistency() != after.Policy.Consistency() || after.Cost != 1 {
				t.Fatal("provider SAML registration changed canonical actor, tenant or full-IP debit", i)
			}
		}
	}
	if f.rate.calls != 3 || f.denials.Load() != 0 {
		t.Fatal("successful provider SAML registration performed extra admission or denial effects")
	}
}

func TestSSOProviderRegisterSAMLRejectsInvalidInputsAndMixedProfilesBeforeStorage(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(providerRegisterSAMLRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit SSO provider SAML registration")
	}
	config := f.c.Network
	config.PublicHosts = []string{"public.example"}
	resolver, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	r := request(f, "/v1/sso/provider/register-saml", `{}`, true)
	facts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, operationID := range []string{"identity.sso.provider.register-oidc", "identity.sso.provider.register-oauth", "", "identity.sso.provider-register-saml", "identity.sso.provider.RegisterSAML", "identity.sso.provider.register-saml ", "identity.sso.provider.update", "identity.sso.provider.enable", "identity.sso.provider.disable", "identity.sso.provider.delete", "identity.sso.directory-sync-start", "identity.admin.user-ban"} {
		if retry, err := admitter.AdmitProviderRegisterSAML(t.Context(), facts, operationID, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unsupported operation reached provider SAML registration storage", operationID, retry, err)
		}
	}
	for _, user := range []identity.UserID{"", "with space", identity.UserID(strings.Repeat("a", 129))} {
		if retry, err := admitter.AdmitProviderRegisterSAML(t.Context(), facts, "identity.sso.provider.register-saml", user); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("invalid provider SAML registration actor reached storage", retry, err)
		}
	}
	r.TLS = nil
	plaintextFacts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	publicRequest := request(f, "/v1/sso/provider/register-saml", `{}`, true)
	publicRequest.Host = "public.example"
	publicFacts, err := resolver.Resolve(publicRequest)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []identityhttp.NetworkFacts{{}, publicFacts, plaintextFacts} {
		if retry, err := admitter.AdmitProviderRegisterSAML(t.Context(), invalid, "identity.sso.provider.register-saml", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unproven HTTPS tenant facts reached provider SAML registration storage", retry, err)
		}
	}
	if retry, err := admitter.AdmitProviderRegisterSAML(nil, facts, "identity.sso.provider.register-saml", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
		t.Fatal("missing provider SAML registration context reached storage", retry, err)
	}
	if _, err := f.c.AdminRate.Admit(t.Context(), facts, organization.Operation("identity.sso.provider.register-saml"), "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || f.rate.calls != 0 {
		t.Fatal("generic organization admission broadened to provider SAML registration")
	}
	for _, other := range []func(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error){f.c.AdminRate.AdmitProviderRegisterOIDC, f.c.AdminRate.AdmitProviderRegisterOAuth, f.c.AdminRate.AdmitProviderUpdate, f.c.AdminRate.AdmitProviderEnable, f.c.AdminRate.AdmitProviderDisable, f.c.AdminRate.AdmitEnforcementUpdate, f.c.AdminRate.AdmitDirectorySync, f.c.AdminRate.AdmitUserStatus, f.c.AdminRate.AdmitSessionAdministration} {
		if retry, err := other(t.Context(), facts, "identity.sso.provider.register-saml", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unrelated administrative method accepted provider SAML registration", retry, err)
		}
	}
	var nilLimiter *organizationhttp.AdminRateLimiter
	for _, limiter := range []*organizationhttp.AdminRateLimiter{nilLimiter, {}, f.c.AdminRate} {
		if limiter == f.c.AdminRate {
			if err := limiter.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if retry, err := any(limiter).(providerRegisterSAMLRateAdmitter).AdmitProviderRegisterSAML(t.Context(), facts, "identity.sso.provider.register-saml", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unconfigured or closed provider SAML registration owner reached storage", retry, err)
		}
	}
	if f.denials.Load() != 0 {
		t.Fatal("invalid provider SAML registration admission created denial audit")
	}
}

func TestSSOProviderRegisterSAMLAuditsFailuresAndFailsClosed(t *testing.T) {
	for _, mode := range []string{"unknown-backend", "unavailable-backend", "panic-backend", "failed-audit", "panic-audit", "canceled-context"} {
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
			admitter, ok := any(limiter).(providerRegisterSAMLRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit SSO provider SAML registration")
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
			facts, err := resolver.Resolve(request(f, "/v1/sso/provider/register-saml", `{}`, true))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "canceled-context" {
				cancel()
			}
			retry, err := admitter.AdmitProviderRegisterSAML(ctx, facts, "identity.sso.provider.register-saml", "user-a")
			if !errors.Is(err, identityhttp.ErrRateUnavailable) || retry != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("provider SAML registration failed open or leaked diagnostics", retry, err)
			}
			wantReason, wantCalls := "unavailable", 1
			if mode == "failed-audit" || mode == "panic-audit" {
				wantReason = "limited"
			}
			if mode == "canceled-context" {
				wantCalls = 0
			}
			if len(events) != 1 || events[0].Operation != "identity.sso.provider.register-saml" || events[0].Reason != wantReason || f.rate.calls != wantCalls {
				t.Fatal("provider SAML registration omitted exact synchronous denial audit or repeated storage effects", events)
			}
		})
	}
}
