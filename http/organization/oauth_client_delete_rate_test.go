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

type oauthClientDeleteRateAdmitter interface {
	AdmitOAuthClientDelete(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

func TestOAuthClientDeleteSharesAdministrativeBudgetsAndExactDenialAudit(t *testing.T) {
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
						t.Fatal("OAuth client-delete denial audit lacks admission deadline")
					}
					events = append(events, event)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { limiter.Close() })
			admitter, ok := any(limiter).(oauthClientDeleteRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit OAuth client deletion")
			}
			resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
			if err != nil {
				t.Fatal(err)
			}
			resolve := func(remoteAddr string) identityhttp.NetworkFacts {
				t.Helper()
				r := request(f, "/v1/oauth-server/client-delete", `{}`, true)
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
				if retry, err := limiter.AdmitProviderDisable(t.Context(), attemptFacts, "identity.sso.provider.disable", user); err != nil || retry != 0 {
					t.Fatal("provider disable exhausted quota before canonical capacity", i, retry, err)
				}
			}
			if retry, err := admitter.AdmitOAuthClientDelete(t.Context(), facts, "user-a"); err != nil || retry != 0 || len(events) != 0 {
				t.Fatal("OAuth client deletion did not consume final shared token", retry, err)
			}
			if retry, err := admitter.AdmitOAuthClientDelete(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
				t.Fatal("OAuth client deletion did not observe exhausted administrative budget", retry, err)
			}
			if len(events) != 1 || events[0].Operation != "identity.oauth-server.client-delete" || events[0].Reason != "limited" {
				t.Fatal("OAuth client-delete denial lost exact attribution", events)
			}
			if retry, err := limiter.AdmitProviderDisable(t.Context(), facts, "identity.sso.provider.disable", "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
				t.Fatal("OAuth client deletion did not debit neighboring administrative quota", retry, err)
			}
			if len(events) != 2 || events[1].Operation != "identity.sso.provider.disable" || events[1].Reason != "limited" {
				t.Fatal("OAuth client deletion changed neighboring denial attribution", events)
			}
		})
	}
}

func TestOAuthClientDeleteRepeatsUseFreshCanonicalDebits(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(oauthClientDeleteRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit OAuth client deletion")
	}
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/oauth-server/client-delete", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := f.c.AdminRate.AdmitOAuthClientCreate(t.Context(), facts, "user-a"); err != nil || retry != 0 {
		t.Fatal(retry, err)
	}
	canonical := f.rate.last
	previousID := canonical.CommandID
	for range 2 {
		if retry, err := admitter.AdmitOAuthClientDelete(t.Context(), facts, "user-a"); err != nil || retry != 0 {
			t.Fatal("OAuth client-delete admission failed", retry, err)
		}
		if f.rate.last.CommandID == "" || f.rate.last.CommandID == previousID || len(f.rate.last.Requests) != 3 {
			t.Fatal("OAuth client deletion reused an attempt or split canonical atomic debit")
		}
		previousID = f.rate.last.CommandID
		for i, before := range canonical.Requests {
			after := f.rate.last.Requests[i]
			if before.Key != after.Key || before.Policy.ID() != after.Policy.ID() || before.Policy.Capacity() != after.Policy.Capacity() || before.Policy.Period() != after.Policy.Period() || before.Policy.Consistency() != after.Policy.Consistency() || after.Cost != 1 {
				t.Fatal("OAuth client deletion changed canonical actor, tenant or full-IP debit", i)
			}
		}
	}
	if f.rate.calls != 3 || f.denials.Load() != 0 {
		t.Fatal("successful OAuth client deletion performed extra admission or denial effects")
	}
}

func TestOAuthClientDeleteValidatesBeforeStorage(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(oauthClientDeleteRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit OAuth client deletion")
	}
	config := f.c.Network
	config.PublicHosts = []string{"public.example"}
	resolver, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	r := request(f, "/v1/oauth-server/client-delete", `{}`, true)
	facts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalidUser := range []identity.UserID{"", " ", identity.UserID(strings.Repeat("u", 129)), "user\x7f", "\xff"} {
		if retry, err := admitter.AdmitOAuthClientDelete(t.Context(), facts, invalidUser); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("missing or malformed current actor reached client-delete rate storage", retry, err)
		}
	}
	r.TLS = nil
	plaintextFacts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	publicRequest := request(f, "/v1/oauth-server/client-delete", `{}`, true)
	publicRequest.Host = "public.example"
	publicFacts, err := resolver.Resolve(publicRequest)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []identityhttp.NetworkFacts{{}, publicFacts, plaintextFacts} {
		if retry, err := admitter.AdmitOAuthClientDelete(t.Context(), invalid, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unproven HTTPS tenant facts reached client-delete rate storage", retry, err)
		}
	}
	if retry, err := admitter.AdmitOAuthClientDelete(nil, facts, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
		t.Fatal("missing client-delete context reached rate storage", retry, err)
	}
	var nilLimiter *organizationhttp.AdminRateLimiter
	for _, limiter := range []*organizationhttp.AdminRateLimiter{nilLimiter, {}, f.c.AdminRate} {
		if limiter == f.c.AdminRate {
			if err := limiter.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if retry, err := any(limiter).(oauthClientDeleteRateAdmitter).AdmitOAuthClientDelete(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unconfigured or closed client-delete rate owner reached storage", retry, err)
		}
	}
	if f.denials.Load() != 0 {
		t.Fatal("invalid client-delete admission created denial audit")
	}
}

func TestOAuthClientDeleteAuditsFailuresAndFailsClosed(t *testing.T) {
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
			admitter, ok := any(limiter).(oauthClientDeleteRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit OAuth client deletion")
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
			facts, err := resolver.Resolve(request(f, "/v1/oauth-server/client-delete", `{}`, true))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "canceled-context" {
				cancel()
			}
			retry, err := admitter.AdmitOAuthClientDelete(ctx, facts, "user-a")
			if !errors.Is(err, identityhttp.ErrRateUnavailable) || retry != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("OAuth client-delete failure did not fail closed or exposed diagnostics", retry, err)
			}
			wantReason, wantCalls := "unavailable", 1
			if mode == "failed-audit" || mode == "panic-audit" {
				wantReason = "limited"
			}
			if mode == "canceled-context" {
				wantCalls = 0
			}
			if len(events) != 1 || events[0].Operation != "identity.oauth-server.client-delete" || events[0].Reason != wantReason || f.rate.calls != wantCalls {
				t.Fatal("OAuth client deletion omitted exact synchronous denial audit or repeated storage effects", events)
			}
		})
	}
}
