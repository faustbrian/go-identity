package organizationhttp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
)

func TestAuditLegalHoldAdmissionChargesEachExactOperation(t *testing.T) {
	f := newFixture(t)
	var events []organizationhttp.AdminRateEvent
	limiter, err := organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
		Shared: &budgetBackend{used: make(map[string]uint64)}, Namespace: "organization-test", Key: [32]byte{1},
		Now: func() time.Time { return f.now }, MaximumDuration: time.Second,
		Denied: func(_ context.Context, event organizationhttp.AdminRateEvent) error {
			events = append(events, event)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limiter.Close() })
	resolver, err := identityhttp.NewNetworkResolver(f.c.Network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(request(f, "/v1/audit-retention/legal-hold/create", `{}`, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"identity.audit-retention.legal-hold.create", "identity.audit-retention.legal-hold.update", "identity.audit-retention.legal-hold.release"} {
		if retry, err := limiter.AdmitAuditLegalHold(t.Context(), facts, op, "user-a"); err != nil || retry != 0 {
			t.Fatalf("%s = %v, %v", op, retry, err)
		}
	}
	// The actor budget is shared: exhaust it and the next hold is limited
	// under its own exact operation name.
	for range 30 {
		_, _ = limiter.AdmitAuditLegalHold(t.Context(), facts, "identity.audit-retention.legal-hold.update", "user-a")
	}
	if _, err := limiter.AdmitAuditLegalHold(t.Context(), facts, "identity.audit-retention.legal-hold.release", "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) {
		t.Fatalf("exhausted actor budget = %v", err)
	}
	if len(events) == 0 || events[len(events)-1].Operation != "identity.audit-retention.legal-hold.release" {
		t.Fatalf("denial audit lost the exact operation: %#v", events)
	}
	for _, op := range []string{"identity.audit-retention.policy.update", "identity.audit-retention.legal-hold.other", ""} {
		if _, err := limiter.AdmitAuditLegalHold(t.Context(), facts, op, "user-a"); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatalf("operation %q = %v", op, err)
		}
	}
}
