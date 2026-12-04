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

func TestAuditSearchRateSharesAuditReadBudgetsAndExactDenialAudit(t *testing.T) {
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
						t.Fatal("audit search denial audit lacks admission deadline")
					}
					events = append(events, event)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { limiter.Close() })
			resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
			if err != nil {
				t.Fatal(err)
			}
			resolve := func(remoteAddr string) identityhttp.NetworkFacts {
				t.Helper()
				r := request(f, "/v1/audit/search", "", false)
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
				admitRead := limiter.AdmitAuditGet
				if i%2 != 0 {
					admitRead = limiter.AdmitAuditList
				}
				if retry, err := admitRead(t.Context(), attemptFacts, user); err != nil || retry != 0 {
					t.Fatal("audit reads exhausted quota before canonical capacity", i, retry, err)
				}
			}
			if retry, err := limiter.AdmitAuditSearch(t.Context(), facts, "user-a"); err != nil || retry != 0 || len(events) != 0 {
				t.Fatal("audit search did not consume final shared token", retry, err)
			}
			if retry, err := limiter.AdmitAuditSearch(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
				t.Fatal("audit search bypassed exhausted audit read budget", retry, err)
			}
			if len(events) != 1 || events[0].Operation != "identity.audit.search" || events[0].Reason != "limited" {
				t.Fatal("audit search denial lost exact attribution", events)
			}
			if retry, err := limiter.AdmitAuditGet(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
				t.Fatal("audit search did not debit audit get quota", retry, err)
			}
			if len(events) != 2 || events[1].Operation != "identity.audit.get" || events[1].Reason != "limited" {
				t.Fatal("shared audit search admission changed audit get attribution", events)
			}
			if retry, err := limiter.AdmitAuditList(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
				t.Fatal("audit search did not debit audit list quota", retry, err)
			}
			if len(events) != 3 || events[2].Operation != "identity.audit.list" || events[2].Reason != "limited" {
				t.Fatal("shared audit search admission changed audit list attribution", events)
			}
		})
	}
}

func TestAuditSearchRateUsesFreshCanonicalDebits(t *testing.T) {
	f := newFixture(t)
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/audit/search", "", false))
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := f.c.AdminRate.AdmitAuditGet(t.Context(), facts, "user-a"); err != nil || retry != 0 {
		t.Fatal(retry, err)
	}
	canonical := f.rate.last
	previousID := canonical.CommandID
	for range 2 {
		if retry, err := f.c.AdminRate.AdmitAuditSearch(t.Context(), facts, "user-a"); err != nil || retry != 0 {
			t.Fatal("audit search admission failed", retry, err)
		}
		if f.rate.last.CommandID == "" || f.rate.last.CommandID == previousID || len(f.rate.last.Requests) != 3 {
			t.Fatal("audit search reused an attempt or split canonical atomic debit")
		}
		previousID = f.rate.last.CommandID
		for i, before := range canonical.Requests {
			after := f.rate.last.Requests[i]
			if before.Key != after.Key || before.Policy.ID() != after.Policy.ID() || before.Policy.Capacity() != after.Policy.Capacity() || before.Policy.Period() != after.Policy.Period() || before.Policy.Consistency() != after.Policy.Consistency() || after.Cost != 1 {
				t.Fatal("audit search changed canonical actor, tenant or full-IP debit", i)
			}
		}
	}
	if f.rate.calls != 3 || f.denials.Load() != 0 {
		t.Fatal("successful audit search performed extra admission or denial effects")
	}
}

func TestAuditExportChargesExistingSearchBudgetAndKeepsItsOwnAudit(t *testing.T) {
	f := newFixture(t)
	var denied []organizationhttp.AdminRateEvent
	limiter, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
		Shared: &budgetBackend{used: make(map[string]uint64)}, Namespace: "audit-export-test", Key: [32]byte{1},
		Now: func() time.Time { return f.now }, MaximumDuration: time.Second,
		Denied: func(_ context.Context, event organizationhttp.AdminRateEvent) error {
			denied = append(denied, event)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer limiter.Close()
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/audit/export", "", false))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 29 {
		if wait, err := limiter.AdmitAuditSearch(t.Context(), facts, "user-a"); err != nil || wait != 0 {
			t.Fatalf("search attempt %d did not use shared quota: %v", i, err)
		}
	}
	if wait, err := limiter.AdmitAuditExport(t.Context(), facts, "user-a"); err != nil || wait != 0 {
		t.Fatal("export did not use final actor token", err)
	}
	if wait, err := limiter.AdmitAuditExport(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || wait != 2*time.Second ||
		len(denied) != 1 || denied[0].Operation != "identity.audit.export" || denied[0].Reason != "limited" {
		t.Fatal("export retry bypassed shared quota or lost exact denial attribution", err)
	}
}

func TestAuditSearchRateRejectsInvalidScopesBeforeEffects(t *testing.T) {
	f := newFixture(t)
	config := f.c.Network
	config.PublicHosts = []string{"public.example"}
	resolver, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	r := request(f, "/v1/audit/search", "", false)
	facts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []identity.UserID{"", "with space", identity.UserID(strings.Repeat("a", 129))} {
		if retry, err := f.c.AdminRate.AdmitAuditSearch(t.Context(), facts, user); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("invalid audit search actor reached storage", retry, err)
		}
	}
	r.TLS = nil
	plaintextFacts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	publicRequest := request(f, "/v1/audit/search", "", false)
	publicRequest.Host = "public.example"
	publicFacts, err := resolver.Resolve(publicRequest)
	if err != nil {
		t.Fatal(err)
	}
	unknownRequest := request(f, "/v1/audit/search", "", false)
	unknownRequest.Host = "unknown.example"
	unknownFacts, err := resolver.Resolve(unknownRequest)
	if err == nil {
		t.Fatal("unknown host unexpectedly resolved")
	}
	for _, invalid := range []identityhttp.NetworkFacts{{}, publicFacts, plaintextFacts, unknownFacts} {
		if retry, err := f.c.AdminRate.AdmitAuditSearch(t.Context(), invalid, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unproven HTTPS tenant facts reached audit search storage", retry, err)
		}
	}
	if retry, err := f.c.AdminRate.AdmitAuditSearch(nil, facts, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
		t.Fatal("missing audit search context reached storage", retry, err)
	}
	if _, err := f.c.AdminRate.Admit(t.Context(), facts, organization.Operation("identity.audit.search"), "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || f.rate.calls != 0 {
		t.Fatal("generic organization admission broadened to audit search")
	}
	for _, other := range []func(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error){f.c.AdminRate.AdmitDirectorySync, f.c.AdminRate.AdmitUserStatus, f.c.AdminRate.AdmitSessionAdministration} {
		if retry, err := other(t.Context(), facts, "identity.audit.search", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unrelated administrative method accepted audit search", retry, err)
		}
	}
	var nilLimiter *organizationhttp.AdminRateLimiter
	for _, limiter := range []*organizationhttp.AdminRateLimiter{nilLimiter, {}, f.c.AdminRate} {
		if limiter == f.c.AdminRate {
			if err := limiter.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if retry, err := limiter.AdmitAuditSearch(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unconfigured or closed audit search owner reached storage", retry, err)
		}
	}
	if f.denials.Load() != 0 {
		t.Fatal("invalid audit search admission created denial audit")
	}
}

func TestAuditSearchRateAuditsDependencyFailuresAndFailsClosed(t *testing.T) {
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
			facts, err := resolver.Resolve(request(f, "/v1/audit/search", "", false))
			if err != nil {
				t.Fatal(err)
			}
			retry, err := limiter.AdmitAuditSearch(t.Context(), facts, "user-a")
			if !errors.Is(err, identityhttp.ErrRateUnavailable) || retry != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("audit search failed open or leaked diagnostics", retry, err)
			}
			wantReason := "unavailable"
			if mode == "failed-audit" || mode == "panic-audit" {
				wantReason = "limited"
			}
			if len(events) != 1 || events[0].Operation != "identity.audit.search" || events[0].Reason != wantReason || f.rate.calls != 1 {
				t.Fatal("audit search omitted exact synchronous denial audit or repeated storage effects", events)
			}
		})
	}
}
