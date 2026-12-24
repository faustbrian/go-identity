package postgres

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// skewedPasswordSession is a password session the application stamped at
// stamped, which may lead or trail the database time the link judges it on.
func skewedPasswordSession(t *testing.T, stamped time.Time) session.Session {
	t.Helper()
	policy, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("identifier"), Credential: binding("credential"), SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	original, err := session.NewSession(session.SessionSpec{SessionID: "session", FamilyID: "family", TenantID: "tenant", UserID: "user", Audience: "identity", Version: 1, FamilyVersion: 1, Remember: policy, Authority: authority, Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, IssuedAt: stamped, LastActivityAt: stamped, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: auth.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant", Subject: "user", Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity", IssuedAt: stamped, ExpiresAt: stamped.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	return original
}

// The link callback judges the application-stamped original session on
// database time. Within identity.MaximumStampLead of a session stamped ahead
// it stays fresh; beyond it the callback is refused.
func TestRPLinkRequireFreshAcrossClocks(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		stamped  time.Duration
		admitted bool
	}{
		{"database trails the application by 2s", 2 * time.Second, true},
		{"database trails the application by 100ms", 100 * time.Millisecond, true},
		{"database leads the application by 2s", -2 * time.Second, true},
		{"database trails beyond the maximum stamp lead", identity.MaximumStampLead + 3*time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &rpLinkPhase{flow: rpCallbackFlow{original: skewedPasswordSession(t, now.Add(tc.stamped)), loadedAt: now, binding: rpStartBinding{IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}}}
			err := p.requireFresh(now)
			if tc.admitted && err != nil {
				t.Fatal("a fresh session stamped across clocks was refused", tc.stamped, err)
			}
			if !tc.admitted && err == nil {
				t.Fatal("a session stamped beyond the maximum stamp lead was admitted", tc.stamped)
			}
		})
	}
}
