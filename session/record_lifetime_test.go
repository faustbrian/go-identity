package session_test

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-identity/session"
)

// RecordLifetime judges a record at its latest stamp, which may lead
// LastActivityAt by up to identity.MaximumStampLead. The stored expiry must
// not move with that instant: it is derived from IssuedAt and LastActivityAt
// only.
func TestRecordLifetimeDoesNotExtendTheStoredExpiry(t *testing.T) {
	issued := time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: session.AuthorityBinding{ScopeKey: "global", Version: 1}, Tenant: session.AuthorityBinding{ScopeKey: "tenant", Version: 1}, User: session.AuthorityBinding{ScopeKey: "user", Version: 1}, Identifier: session.AuthorityBinding{ScopeKey: "identifier", Version: 1}, Credential: session.AuthorityBinding{ScopeKey: "credential", Version: 1}, Session: session.AuthorityBinding{ScopeKey: "session", Version: 1}, SessionFamily: session.AuthorityBinding{ScopeKey: "family", Version: 1}, Authorization: session.AuthorityBinding{ScopeKey: "authorization", Version: 1}})
	if err != nil {
		t.Fatal(err)
	}
	spec := session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant-a", UserID: "user-a", Audience: "service-a", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: auth.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant-a", Subject: "user-a", Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: "service-a", IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}, IssuedAt: issued, LastActivityAt: issued}
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := record.RecordLifetime()
	if err != nil {
		t.Fatal(err)
	}
	direct, err := record.Lifetime(issued)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.ExpiresAt.Equal(direct.ExpiresAt) || !stored.AbsoluteExpiresAt.Equal(direct.AbsoluteExpiresAt) {
		t.Fatal("judging instant moved the stored expiry", stored.ExpiresAt, direct.ExpiresAt)
	}
	if !stored.ExpiresAt.Equal(issued.Add(30*time.Minute)) || !stored.AbsoluteExpiresAt.Equal(issued.Add(time.Hour)) {
		t.Fatal("stored expiry is not derived from IssuedAt and LastActivityAt")
	}
}
