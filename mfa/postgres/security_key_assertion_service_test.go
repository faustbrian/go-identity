package mfapostgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

func securityKeyAssertionGrant(t *testing.T, id string) capability.Grant {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	key := []byte("0123456789abcdef0123456789abcdef")
	signer, err := capability.NewHMACSHA256Signer("signing-v1", key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(key)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.example.test", ID: "signing-v1", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	payload := capability.Payload{Version: 1, Issuer: "https://identity.example.test", Audiences: []string{"identity"}, Subject: "mfa-user", Tenant: "tenant-a", ID: id, Resource: "identity.mfa/continuation", Operation: "identity.mfa.complete", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(10 * time.Minute), MaxUses: 1}
	token, err := capability.Issue(context.Background(), payload, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	grant, err := capability.Verify(context.Background(), token, keys, capability.VerifyOptions{Issuer: "https://identity.example.test", Now: now, Limits: capability.DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

// The service refuses a continuation source's custody unless every part is
// present and names exactly the request's tenant, child and flow.
func TestSecurityKeyAssertionRefusesPartialContinuation(t *testing.T) {
	const child = "AgICAgICAgICAgICAgICAg"
	r := mfa.SecurityKeyAssertOptionsRequest{TenantID: "tenant-a", ContinuationID: child, PreAuthID: "AwMDAwMDAwMDAwMDAwMDAw"}
	valid := SecurityKeyAssertionContinuationBindings{Grant: securityKeyAssertionGrant(t, child), Issuer: "https://identity.example.test", ContinuationID: child, PreAuthID: r.PreAuthID,
		UserID: "user-a", PrimaryCommandID: "AQEBAQEBAQEBAQEBAQEBAQ", PolicyVersion: 3, ExpiresAt: time.Now().Add(time.Minute)}
	if !completeSecurityKeyContinuation(valid, r) {
		t.Fatal("complete continuation custody refused")
	}
	for name, change := range map[string]func(*SecurityKeyAssertionContinuationBindings){
		"zero grant":      func(b *SecurityKeyAssertionContinuationBindings) { b.Grant = capability.Grant{} },
		"foreign grant":   func(b *SecurityKeyAssertionContinuationBindings) { b.Grant = securityKeyAssertionGrant(t, "BAQEBAQEBAQEBAQEBAQEBA") },
		"missing issuer":  func(b *SecurityKeyAssertionContinuationBindings) { b.Issuer = "" },
		"foreign issuer":  func(b *SecurityKeyAssertionContinuationBindings) { b.Issuer = "https://other.example.test" },
		"foreign child":   func(b *SecurityKeyAssertionContinuationBindings) { b.ContinuationID = "BAQEBAQEBAQEBAQEBAQEBA" },
		"foreign flow":    func(b *SecurityKeyAssertionContinuationBindings) { b.PreAuthID = "BQUFBQUFBQUFBQUFBQUFBQ" },
		"missing user":    func(b *SecurityKeyAssertionContinuationBindings) { b.UserID = "" },
		"missing primary": func(b *SecurityKeyAssertionContinuationBindings) { b.PrimaryCommandID = "" },
		"missing policy":  func(b *SecurityKeyAssertionContinuationBindings) { b.PolicyVersion = 0 },
		"missing expiry":  func(b *SecurityKeyAssertionContinuationBindings) { b.ExpiresAt = time.Time{} },
		"expired child":   func(b *SecurityKeyAssertionContinuationBindings) { b.ExpiresAt = time.Now().Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			b := valid
			change(&b)
			if completeSecurityKeyContinuation(b, r) {
				t.Fatal("partial or foreign continuation custody accepted")
			}
		})
	}
	foreignTenant := r
	foreignTenant.TenantID = identity.TenantID("tenant-b")
	if completeSecurityKeyContinuation(valid, foreignTenant) {
		t.Fatal("continuation of another tenant accepted")
	}
}

func TestSecurityKeyAssertionServiceRequiresComposition(t *testing.T) {
	if service, err := NewSecurityKeyAssertionService(nil, SecurityKeyAssertionConfig{}); err == nil || service != nil {
		t.Fatal("unconfigured assertion service composed")
	}
	if _, err := (*SecurityKeyAssertionService)(nil).AssertOptions(t.Context(), mfa.SecurityKeyAssertOptionsRequest{}); err == nil {
		t.Fatal("zero assertion service issued options")
	}
}
