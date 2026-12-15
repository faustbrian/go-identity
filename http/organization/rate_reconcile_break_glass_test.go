package organizationhttp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
)

func TestManagedReconcileAndBreakGlassShareAdminRiskBudget(t *testing.T) {
	fixture := newFixture(t)
	backend := &scimConnectionUpdateBudget{budgetBackend: budgetBackend{used: make(map[string]uint64)}}
	var denied []organizationhttp.AdminRateEvent
	rate, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
		Shared: backend, Namespace: "organization-test", Key: [32]byte{1},
		Now: func() time.Time { return fixture.now }, MaximumDuration: time.Second,
		Denied: func(_ context.Context, event organizationhttp.AdminRateEvent) error {
			denied = append(denied, event)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	resolver, err := identityhttp.NewNetworkResolver(fixture.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(fixture, "/v1/sso/break-glass/issue", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rate.AdmitBreakGlassIssue(t.Context(), facts, "identity.sso.provider.credentials-rotate", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != 0 {
		t.Fatal("break-glass rate adapter admitted a sibling operation", err)
	}
	if _, err := rate.AdmitBreakGlassConsume(t.Context(), facts, "identity.sso.break-glass.issue", "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != 0 {
		t.Fatal("break-glass consume rate adapter admitted issuance", err)
	}
	for range 27 {
		if out, err := rate.AdmitSCIMConnectionUpdate(t.Context(), facts, "user-a"); err != nil || !out.Allowed {
			t.Fatal("SCIM update exhausted shared quota early", err)
		}
	}
	if out, err := rate.AdmitSCIMConnectionReconcile(t.Context(), facts, "user-a"); err != nil || !out.Allowed || out.RetryAfter != 0 {
		t.Fatal("SCIM reconcile could not use the shared quota", err)
	}
	if after, err := rate.AdmitBreakGlassIssue(t.Context(), facts, "identity.sso.break-glass.issue", "user-a"); err != nil || after != 0 {
		t.Fatal("SSO issue could not use the shared quota", err)
	}
	if after, err := rate.AdmitBreakGlassConsume(t.Context(), facts, "identity.sso.break-glass.consume", "user-a"); err != nil || after != 0 {
		t.Fatal("SSO consume could not use the last shared quota", err)
	}
	if out, err := rate.AdmitSCIMConnectionReconcile(t.Context(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 2*time.Second {
		t.Fatal("SCIM reconcile bypassed the exhausted shared budget", err)
	}
	if after, err := rate.AdmitBreakGlassIssue(t.Context(), facts, "identity.sso.break-glass.issue", "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || after != 2*time.Second {
		t.Fatal("SSO issue bypassed the exhausted shared budget", err)
	}
	if after, err := rate.AdmitBreakGlassConsume(t.Context(), facts, "identity.sso.break-glass.consume", "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || after != 2*time.Second {
		t.Fatal("SSO consume bypassed the exhausted shared budget", err)
	}
	if backend.calls != 33 || len(denied) != 3 || denied[0].Operation != "identity.scim.connection-reconcile" || denied[0].Reason != "limited" ||
		denied[1].Operation != "identity.sso.break-glass.issue" || denied[1].Reason != "limited" ||
		denied[2].Operation != "identity.sso.break-glass.consume" || denied[2].Reason != "limited" {
		t.Fatal("did not record each exact operation denial against one shared budget")
	}
}
