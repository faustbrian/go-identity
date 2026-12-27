package passwordpostgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// securityKeyStepSkew is database time relative to the application stamp.
var securityKeyStepSkew = []struct {
	name     string
	database time.Duration
	admitted bool
}{
	{"database trails by 2s", -2 * time.Second, true},
	{"database leads by 100ms", 100 * time.Millisecond, true},
	{"database trails beyond the maximum lead", -identity.MaximumStampLead - time.Second, false},
}

// The security-key completion step judges the application-stamped
// password-primary continuation on database time in kernel work.
func TestSecurityKeyCompletionBrowserAcrossClocks(t *testing.T) {
	stamped := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	remember, _ := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 10 * time.Minute, FreshFor: 15 * time.Minute})
	continuation, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: "AwMDAwMDAwMDAwMDAwMDAw", PrimaryProofID: "primary", PrimaryProofDigest: [32]byte{1}, PrimaryProofExpiresAt: stamped.Add(2 * time.Minute), TenantID: "tenant", SubjectID: "subject", SourcePreAuthID: "AQEBAQEBAQEBAQEBAQEBAQ", Origin: "https://identity.test", AllowedMethods: []string{"security-key"}, PolicyVersion: 3, FactorVersion: 7, RememberPolicy: remember, Purpose: "identity.mfa.complete", Audience: "identity", IssuedAt: stamped, ExpiresAt: stamped.Add(time.Minute), MaxAttempts: 3, AttemptsRemaining: 3, State: mfa.Pending, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	p := &securityKeyCompletionPhase{continuation: &passwordSecurityKeyContinuation{continuation: continuation}, observedUntil: stamped.Add(time.Hour)}
	for _, tc := range securityKeyStepSkew {
		err := p.browser(stamped.Add(tc.database))
		if tc.admitted && err != nil || !tc.admitted && !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal(tc.name, err)
		}
	}
	if err := p.browser(stamped.Add(time.Minute)); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("expired continuation admitted", err)
	}
}

// Bearer completion issues no CSRF token, so it refuses a CSRF key.
func TestSecurityKeyCompletionBearerIssuerRefusesCSRFKey(t *testing.T) {
	csrf, err := session.NewCSRFKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newSecurityKeyCompletionIssuer(&securityKeyCompletionDelivery{}, SigninConfig{CSRFKey: csrf}, true); err == nil {
		t.Fatal("bearer security-key completion accepted a CSRF key")
	}
}

// securityKeyHolder is a comparable type whose field can hold an
// uncomparable value.
type securityKeyHolder struct{ value any }

// A dependency comparison never panics: a comparable type holding an
// uncomparable value is not the same dependency, even as itself.
func TestSameSecurityKeyDependencyNeverPanics(t *testing.T) {
	uncomparable := securityKeyHolder{value: map[string]int{"a": 1}}
	if sameSecurityKeyDependency(uncomparable, uncomparable) {
		t.Fatal("an uncomparable dependency value was the same")
	}
	same := securityKeyHolder{value: "policy"}
	if !sameSecurityKeyDependency(same, same) || sameSecurityKeyDependency(same, securityKeyHolder{value: "other"}) {
		t.Fatal("comparable dependency identity changed")
	}
	if !sameSecurityKeyDependency(nil, nil) || sameSecurityKeyDependency(same, nil) || sameSecurityKeyDependency(nil, same) {
		t.Fatal("absent dependency identity changed")
	}
}
