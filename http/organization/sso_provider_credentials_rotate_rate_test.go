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

type providerCredentialsRotateRateAdmitter interface {
	AdmitProviderCredentialsRotate(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

func TestSSOProviderCredentialsRotateSharesAdministrativeBudgetsAndExactDenialAudit(t *testing.T) {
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
					deadline, bounded := ctx.Deadline()
					if !bounded || time.Until(deadline) > time.Second {
						t.Fatal("credential rotation denial audit lacks bounded admission deadline")
					}
					events = append(events, event)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { limiter.Close() })
			admitter, ok := any(limiter).(providerCredentialsRotateRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit SSO provider credential rotation")
			}
			resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
			if err != nil {
				t.Fatal(err)
			}
			resolve := func(remoteAddr string) identityhttp.NetworkFacts {
				t.Helper()
				r := request(f, "/v1/sso/provider/credentials-rotate", `{}`, true)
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
			if retry, err := admitter.AdmitProviderCredentialsRotate(t.Context(), facts, "identity.sso.provider.credentials-rotate", "user-a"); err != nil || retry != 0 || len(events) != 0 {
				t.Fatal("credential rotation did not consume final shared token", retry, err)
			}
			for i, operation := range []struct {
				id    string
				admit func(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
			}{
				{"identity.sso.provider.credentials-rotate", admitter.AdmitProviderCredentialsRotate},
				{"identity.sso.provider.update", limiter.AdmitProviderUpdate},
				{"identity.sso.provider.enable", limiter.AdmitProviderEnable},
			} {
				if retry, err := operation.admit(t.Context(), facts, operation.id, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
					t.Fatal("credential rotation did not share exhausted administrative budget", operation.id, retry, err)
				}
				if len(events) != i+1 || string(events[i].Operation) != operation.id || events[i].Reason != "limited" {
					t.Fatal("denial lost exact operation attribution", events)
				}
			}
		})
	}
}

func TestSSOProviderCredentialsRotateUsesFreshCanonicalDebits(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(providerCredentialsRotateRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit SSO provider credential rotation")
	}
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/sso/provider/credentials-rotate", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := f.c.AdminRate.AdmitProviderUpdate(t.Context(), facts, "identity.sso.provider.update", "user-a"); err != nil || retry != 0 {
		t.Fatal(retry, err)
	}
	canonical := f.rate.last
	previousID := canonical.CommandID
	for range 2 {
		if retry, err := admitter.AdmitProviderCredentialsRotate(t.Context(), facts, "identity.sso.provider.credentials-rotate", "user-a"); err != nil || retry != 0 {
			t.Fatal("credential rotation admission failed", retry, err)
		}
		if f.rate.last.CommandID == "" || f.rate.last.CommandID == previousID || len(f.rate.last.Requests) != 3 {
			t.Fatal("credential rotation reused an attempt or split canonical atomic debit")
		}
		previousID = f.rate.last.CommandID
		for i, before := range canonical.Requests {
			after := f.rate.last.Requests[i]
			if before.Key != after.Key || before.Policy.ID() != after.Policy.ID() || before.Policy.Capacity() != after.Policy.Capacity() || before.Policy.Period() != after.Policy.Period() || before.Policy.Consistency() != after.Policy.Consistency() || after.Cost != 1 {
				t.Fatal("credential rotation changed canonical actor, tenant or full-IP debit", i)
			}
		}
	}
	if f.rate.calls != 3 || f.denials.Load() != 0 {
		t.Fatal("successful credential rotation performed extra admission or denial effects")
	}
}

func TestSSOProviderCredentialsRotateRejectsInvalidInputsAndMixedProfilesBeforeStorage(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(providerCredentialsRotateRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit SSO provider credential rotation")
	}
	config := f.c.Network
	config.PublicHosts = []string{"public.example"}
	resolver, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	r := request(f, "/v1/sso/provider/credentials-rotate", `{}`, true)
	facts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, operationID := range []string{"", "identity.sso.provider.credentials.rotate", "identity.sso.provider.credentials-rotate ", "identity.sso.provider.Credentials-rotate", "identity.sso.provider.update", "identity.sso.provider.enable", "identity.sso.provider.disable", "identity.sso.directory-sync-start", "identity.admin.user-ban"} {
		if retry, err := admitter.AdmitProviderCredentialsRotate(t.Context(), facts, operationID, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unsupported operation reached credential rotation storage", operationID, retry, err)
		}
	}
	for _, user := range []identity.UserID{"", "with space", identity.UserID(strings.Repeat("a", 129))} {
		if retry, err := admitter.AdmitProviderCredentialsRotate(t.Context(), facts, "identity.sso.provider.credentials-rotate", user); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("invalid credential rotation actor reached storage", retry, err)
		}
	}
	r.TLS = nil
	plaintextFacts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	publicRequest := request(f, "/v1/sso/provider/credentials-rotate", `{}`, true)
	publicRequest.Host = "public.example"
	publicFacts, err := resolver.Resolve(publicRequest)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []identityhttp.NetworkFacts{{}, publicFacts, plaintextFacts} {
		if retry, err := admitter.AdmitProviderCredentialsRotate(t.Context(), invalid, "identity.sso.provider.credentials-rotate", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unproven HTTPS tenant facts reached credential rotation storage", retry, err)
		}
	}
	if retry, err := admitter.AdmitProviderCredentialsRotate(nil, facts, "identity.sso.provider.credentials-rotate", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
		t.Fatal("missing credential rotation context reached storage", retry, err)
	}
	if _, err := f.c.AdminRate.Admit(t.Context(), facts, organization.Operation("identity.sso.provider.credentials-rotate"), "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || f.rate.calls != 0 {
		t.Fatal("generic organization admission broadened to credential rotation")
	}
	for _, other := range []func(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error){f.c.AdminRate.AdmitProviderUpdate, f.c.AdminRate.AdmitProviderEnable, f.c.AdminRate.AdmitProviderDisable, f.c.AdminRate.AdmitProviderRegisterOIDC, f.c.AdminRate.AdmitProviderRegisterOAuth, f.c.AdminRate.AdmitProviderRegisterSAML, f.c.AdminRate.AdmitEnforcementUpdate, f.c.AdminRate.AdmitDirectorySync, f.c.AdminRate.AdmitUserStatus, f.c.AdminRate.AdmitSessionAdministration} {
		if retry, err := other(t.Context(), facts, "identity.sso.provider.credentials-rotate", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unrelated administrative method accepted credential rotation", retry, err)
		}
	}
	var nilLimiter *organizationhttp.AdminRateLimiter
	for _, limiter := range []*organizationhttp.AdminRateLimiter{nilLimiter, {}, f.c.AdminRate} {
		if limiter == f.c.AdminRate {
			if err := limiter.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if retry, err := any(limiter).(providerCredentialsRotateRateAdmitter).AdmitProviderCredentialsRotate(t.Context(), facts, "identity.sso.provider.credentials-rotate", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unconfigured or closed credential rotation owner reached storage", retry, err)
		}
	}
	if f.denials.Load() != 0 {
		t.Fatal("invalid credential rotation admission created denial audit")
	}
}

func TestSSOProviderCredentialsRotateAuditsFailuresAndFailsClosed(t *testing.T) {
	for _, mode := range []string{"unknown-backend", "unavailable-backend", "panic-backend", "failed-audit", "panic-audit", "canceled-context"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			var events []organizationhttp.AdminRateEvent
			limiter, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
				Shared: f.rate, Namespace: "organization-test", Key: [32]byte{1}, Now: func() time.Time { return f.now }, MaximumDuration: time.Second,
				Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
					if deadline, bounded := ctx.Deadline(); !bounded || time.Until(deadline) > time.Second {
						t.Fatal("credential rotation denial audit lacks bounded admission deadline")
					}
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
			admitter, ok := any(limiter).(providerCredentialsRotateRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit SSO provider credential rotation")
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
			facts, err := resolver.Resolve(request(f, "/v1/sso/provider/credentials-rotate", `{}`, true))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "canceled-context" {
				cancel()
			}
			retry, err := admitter.AdmitProviderCredentialsRotate(ctx, facts, "identity.sso.provider.credentials-rotate", "user-a")
			if !errors.Is(err, identityhttp.ErrRateUnavailable) || retry != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("credential rotation failed open or leaked diagnostics", retry, err)
			}
			wantReason, wantCalls := "unavailable", 1
			if mode == "failed-audit" || mode == "panic-audit" {
				wantReason = "limited"
			}
			if mode == "canceled-context" {
				wantCalls = 0
			}
			if len(events) != 1 || events[0].Operation != "identity.sso.provider.credentials-rotate" || events[0].Reason != wantReason || f.rate.calls != wantCalls {
				t.Fatal("credential rotation omitted exact synchronous denial audit or repeated storage effects", events)
			}
		})
	}
}
