package sessionhttp

import (
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

// An owner-returned recovery flow must carry exactly the recovery intent.
// session refuses to build such a transaction otherwise, so the predicate
// is exercised directly on its plain specification.
func TestSSORecoveryPreAuthFlowMatchesOnlyTheRecoveryIntent(t *testing.T) {
	issued := time.Date(2026, 10, 8, 21, 0, 0, 0, time.UTC)
	request := SSORecoveryPreAuthRequest{TenantID: "tenant-a", Origin: "https://tenant.example", OrganizationID: "org-a", PolicyVersion: 7}
	config := SSORecoveryPreAuthConfig{PolicyID: "recovery-policy", PolicyVersion: 3}
	valid := func() session.SSORecoveryPreAuthTransactionSpec {
		return session.SSORecoveryPreAuthTransactionSpec{
			Transaction: session.PreAuthTransactionSpec{Version: 1, Binding: session.PreAuthBinding{ID: "AQEBAQEBAQEBAQEBAQEBAQ", IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute), Intent: session.PreAuthIntent{
				TenantID: "tenant-a", Purpose: session.PreAuthSSORecovery, Action: session.SSORecoveryPreAuthAction, Origin: "https://tenant.example", PolicyID: "recovery-policy", PolicyVersion: 3, Nonce: [32]byte{1},
			}}},
			Scope: session.SSORecoveryPreAuthScope{OrganizationID: "org-a", RecipientID: "recipient-a", PolicyVersion: 7, CapabilityID: "grant-a"},
		}
	}
	if !ssoRecoveryPreAuthFlowMatches(valid(), request, config) {
		t.Fatal("the exact recovery flow does not match")
	}
	remember, err := session.ResolveRememberPolicy(session.PersistentSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*session.PreAuthIntent){
		"purpose":            func(i *session.PreAuthIntent) { i.Purpose = session.PreAuthSessionIssuance },
		"action":             func(i *session.PreAuthIntent) { i.Action = "identity.sso.other" },
		"callback":           func(i *session.PreAuthIntent) { i.CallbackURL = "https://tenant.example/callback" },
		"remember":           func(i *session.PreAuthIntent) { i.Remember = remember },
		"identifier binding": func(i *session.PreAuthIntent) { i.IdentifierBinding = [32]byte{1} },
	} {
		spec := valid()
		edit(&spec.Transaction.Binding.Intent)
		if ssoRecoveryPreAuthFlowMatches(spec, request, config) {
			t.Fatalf("a flow with another %s matched", name)
		}
	}
}
