package organizationhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organization "github.com/faustbrian/go-organization"
)

type authorizationRateAdmitter interface {
	AdmitAuthorizationAdministration(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

func TestAuthorizationAdministrationRateSharesAdministrativeBudgetsAndExactDenialAudit(t *testing.T) {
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
						t.Fatal("authorization administration denial audit lacks admission deadline")
					}
					events = append(events, event)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { limiter.Close() })
			admitter, ok := any(limiter).(authorizationRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit authorization administration")
			}
			resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
			if err != nil {
				t.Fatal(err)
			}
			resolve := func(remoteAddr string) identityhttp.NetworkFacts {
				t.Helper()
				r := request(f, "/v1/admin/user-role-set", "", false)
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
			if retry, err := admitter.AdmitAuthorizationAdministration(t.Context(), facts, "identity.admin.user-role-set", "user-a"); err != nil || retry != 0 || len(events) != 0 {
				t.Fatal("authorization administration did not consume final shared token", retry, err)
			}
			if retry, err := admitter.AdmitAuthorizationAdministration(t.Context(), facts, "identity.admin.user-role-set", "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
				t.Fatal("authorization administration bypassed exhausted administrative budget", retry, err)
			}
			if len(events) != 1 || events[0].Operation != "identity.admin.user-role-set" || events[0].Reason != "limited" {
				t.Fatal("authorization administration denial lost exact attribution", events)
			}
			if retry, err := limiter.AdmitUserStatus(t.Context(), facts, "identity.admin.user-unban", "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || retry != 2*time.Second {
				t.Fatal("authorization administration did not debit user-status quota", retry, err)
			}
		})
	}
}

func TestAuthorizationAdministrationRateUsesFreshCanonicalDebits(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(authorizationRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit authorization administration")
	}
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/admin/user-role-set", "", false))
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := f.c.AdminRate.AdmitUserStatus(t.Context(), facts, "identity.admin.user-ban", "user-a"); err != nil || retry != 0 {
		t.Fatal(retry, err)
	}
	canonical := f.rate.last
	previousID := canonical.CommandID
	for range 2 {
		if retry, err := admitter.AdmitAuthorizationAdministration(t.Context(), facts, "identity.admin.user-role-set", "user-a"); err != nil || retry != 0 {
			t.Fatal("authorization administration admission failed", retry, err)
		}
		if f.rate.last.CommandID == "" || f.rate.last.CommandID == previousID || len(f.rate.last.Requests) != 3 {
			t.Fatal("authorization administration reused an attempt or split canonical atomic debit")
		}
		previousID = f.rate.last.CommandID
		for i, before := range canonical.Requests {
			after := f.rate.last.Requests[i]
			if before.Key != after.Key || before.Policy.ID() != after.Policy.ID() || before.Policy.Capacity() != after.Policy.Capacity() || before.Policy.Period() != after.Policy.Period() || before.Policy.Consistency() != after.Policy.Consistency() || after.Cost != 1 {
				t.Fatal("authorization administration changed canonical actor, tenant or full-IP debit", i)
			}
		}
	}
	if f.rate.calls != 3 || f.denials.Load() != 0 {
		t.Fatal("successful authorization administration performed extra admission or denial effects")
	}
}

func TestAuthorizationAdministrationRateRejectsInvalidScopesBeforeStorage(t *testing.T) {
	f := newFixture(t)
	admitter, ok := any(f.c.AdminRate).(authorizationRateAdmitter)
	if !ok {
		t.Fatal("shared administrative owner cannot admit authorization administration")
	}
	config := f.c.Network
	config.PublicHosts = []string{"public.example"}
	resolver, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	r := request(f, "/v1/admin/user-role-set", "", false)
	facts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []identity.UserID{"", "with space", identity.UserID(strings.Repeat("a", 129))} {
		if retry, err := admitter.AdmitAuthorizationAdministration(t.Context(), facts, "identity.admin.user-role-set", user); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("invalid authorization administration actor reached storage", retry, err)
		}
	}
	r.TLS = nil
	plaintextFacts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	publicRequest := request(f, "/v1/admin/user-role-set", "", false)
	publicRequest.Host = "public.example"
	publicFacts, err := resolver.Resolve(publicRequest)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []identityhttp.NetworkFacts{{}, publicFacts, plaintextFacts} {
		if retry, err := admitter.AdmitAuthorizationAdministration(t.Context(), invalid, "identity.admin.user-role-set", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unproven HTTPS tenant facts reached authorization administration storage", retry, err)
		}
	}
	//glippy:ignore nil-context -- Intentional invalid input verifies fail-closed admission.
	if retry, err := admitter.AdmitAuthorizationAdministration(nil, facts, "identity.admin.user-role-set", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
		t.Fatal("missing authorization administration context reached storage", retry, err)
	}
	if _, err := f.c.AdminRate.Admit(t.Context(), facts, organization.Operation("identity.admin.user-role-set"), "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || f.rate.calls != 0 {
		t.Fatal("generic organization admission broadened to authorization administration")
	}
	for _, other := range []func(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error){f.c.AdminRate.AdmitDirectorySync, f.c.AdminRate.AdmitUserStatus, f.c.AdminRate.AdmitSessionAdministration} {
		if retry, err := other(t.Context(), facts, "identity.admin.user-role-set", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unrelated administrative method accepted authorization administration", retry, err)
		}
	}
	var nilLimiter *organizationhttp.AdminRateLimiter
	for _, limiter := range []*organizationhttp.AdminRateLimiter{nilLimiter, {}, f.c.AdminRate} {
		if limiter == f.c.AdminRate {
			if err := limiter.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if retry, err := any(limiter).(authorizationRateAdmitter).AdmitAuthorizationAdministration(t.Context(), facts, "identity.admin.user-role-set", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("unconfigured or closed authorization administration owner reached storage", retry, err)
		}
	}
	if f.denials.Load() != 0 {
		t.Fatal("invalid authorization administration admission created denial audit")
	}
}

func TestAuthorizationAdministrationRateAuditsFailuresAndFailsClosed(t *testing.T) {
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
			admitter, ok := any(limiter).(authorizationRateAdmitter)
			if !ok {
				t.Fatal("shared administrative owner cannot admit authorization administration")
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
			facts, err := resolver.Resolve(request(f, "/v1/admin/user-role-set", "", false))
			if err != nil {
				t.Fatal(err)
			}
			retry, err := admitter.AdmitAuthorizationAdministration(t.Context(), facts, "identity.admin.user-role-set", "user-a")
			if !errors.Is(err, identityhttp.ErrRateUnavailable) || retry != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("authorization administration failed open or leaked diagnostics", retry, err)
			}
			wantReason := "unavailable"
			if mode == "failed-audit" || mode == "panic-audit" {
				wantReason = "limited"
			}
			if len(events) != 1 || events[0].Operation != "identity.admin.user-role-set" || events[0].Reason != wantReason || f.rate.calls != 1 {
				t.Fatal("authorization administration omitted exact synchronous denial audit or repeated storage effects", events)
			}
		})
	}
}

func TestAuthorizationAdministrationRateAdmitsOnlyRateAdminOperations(t *testing.T) {
	f := newFixture(t)
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/admin/permission-check", "", false))
	if err != nil {
		t.Fatal(err)
	}
	// permission-check is rate.safe in http/catalog.json, not this quota, and
	// the platform bootstrap has no route.
	for _, other := range []string{"identity.admin.permission-check", "identity.platform.bootstrap-administrator", "identity.platform.catalog-drain", "identity.admin.user-ban", "identity.audit.get", "identity.admin.session-list", ""} {
		if retry, err := f.c.AdminRate.AdmitAuthorizationAdministration(t.Context(), facts, other, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 || f.rate.calls != 0 {
			t.Fatal("authorization admission broadened", other, retry, err)
		}
	}
}

// Every operation http/catalog.json selects for rate.admin among the
// authorization routes and the admin user deletion is admitted on the shared
// quota.
func TestAuthorizationAdministrationRateAdmitsTheCatalogRateAdminOperations(t *testing.T) {
	var catalog struct {
		Operations []struct {
			ID         string  `json:"id"`
			RatePolicy *string `json:"rate_policy"`
		} `json:"operations"`
	}
	wire, err := os.ReadFile("../catalog.json")
	if err != nil || json.Unmarshal(wire, &catalog) != nil {
		t.Fatal("catalog unavailable", err)
	}
	selected := 0
	for _, op := range catalog.Operations {
		if op.RatePolicy == nil || *op.RatePolicy != "rate.admin" || op.ID != "identity.admin.user-role-set" && op.ID != "identity.admin.user-delete" && !strings.HasPrefix(op.ID, "identity.platform.") {
			continue
		}
		selected++
		f := newFixture(t)
		resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
		if err != nil {
			t.Fatal(err)
		}
		facts, err := resolver.Resolve(request(f, "/v1/admin/user-role-set", "", false))
		if err != nil {
			t.Fatal(err)
		}
		if retry, err := f.c.AdminRate.AdmitAuthorizationAdministration(t.Context(), facts, op.ID, "user-a"); err != nil || retry != 0 || f.rate.calls != 1 {
			t.Fatal("rate.admin authorization operation refused", op.ID, retry, err)
		}
	}
	if selected != 8 {
		t.Fatal("catalog rate.admin authorization operations changed", selected)
	}
}
