package sessionhttp

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func databaseStampedOAuthSession(t *testing.T, stamped time.Time) (session.Session, auth.Proof) {
	t.Helper()
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: 30 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	vector := session.AuthoritySnapshotSpec{}
	for i, binding := range []*session.AuthorityBinding{&vector.Global, &vector.Tenant, &vector.User, &vector.Identifier, &vector.Credential, &vector.SessionFamily, &vector.Session, &vector.Authorization} {
		*binding = session.AuthorityBinding{ScopeKey: string(rune('a' + i)), Version: 1}
	}
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 1}}
	authority, err := session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	proof := auth.Proof{ID: "AwMDAwMDAwMDAwMDAwMDAw", Tenant: "tenant", Subject: "user", Method: "oauth", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity", IssuedAt: stamped, ExpiresAt: stamped.Add(time.Minute)}
	record, err := session.NewSession(session.SessionSpec{SessionID: "session", FamilyID: "family", TenantID: "tenant", UserID: "user", Audience: "identity", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, IssuedAt: stamped, LastActivityAt: stamped,
		Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: proof, ProofVersion: 1, CredentialID: "oauth", CredentialVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	return record, proof
}

// TestLifetimeAcrossClocksJudgesSessionsAfterGet covers the HTTP reads after
// Get (session get, refresh, anonymous get, transfer get and the account-set
// handlers): Get admits a session whose database-stamped IssuedAt leads this
// host, so each later read judges it at the same instant.
func TestLifetimeAcrossClocksJudgesSessionsAfterGet(t *testing.T) {
	stamped := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	record, _ := databaseStampedOAuthSession(t, stamped)
	life, err := lifetimeAcrossClocks(record, stamped.Add(-100*time.Millisecond))
	if err != nil {
		t.Fatal("app clock trailing the database stamp by 100ms denied", err)
	}
	if _, err := lifetimeAcrossClocks(record, stamped.Add(-(identity.MaximumStampLead + time.Second))); err == nil {
		t.Fatal("stamp beyond the maximum lead admitted")
	}
	if _, err := lifetimeAcrossClocks(record, life.ExpiresAt); err == nil {
		t.Fatal("expired session admitted")
	}
}
