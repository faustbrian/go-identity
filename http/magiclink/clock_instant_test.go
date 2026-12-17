package magiclinkhttp

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// databaseStampedMagicLinkSession builds a magic-link session whose IssuedAt,
// LastActivityAt and AuthenticatedAt stand for database-clock stamps.
func databaseStampedMagicLinkSession(t *testing.T, stamped time.Time) (session.Session, time.Time) {
	t.Helper()
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: 30 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	vector := session.AuthoritySnapshotSpec{}
	for i, binding := range []*session.AuthorityBinding{&vector.Global, &vector.Tenant, &vector.User, &vector.Identifier, &vector.Credential, &vector.SessionFamily, &vector.Session, &vector.Authorization} {
		*binding = session.AuthorityBinding{ScopeKey: string(rune('a' + i)), Version: 1}
	}
	authority, err := session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	validUntil := stamped.Add(time.Minute)
	metadata, err := session.NewMagicLinkAuthentication(session.MagicLinkAuthenticationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", RequestCommandID: "AgICAgICAgICAgICAgICAg", CapabilityID: "AwMDAwMDAwMDAwMDAwMDAw",
		IdentifierID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: stamped, ValidUntil: validUntil})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithMagicLink(session.SessionSpec{SessionID: "session", FamilyID: "family", TenantID: "tenant", UserID: "user", Audience: "identity", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, IssuedAt: stamped, LastActivityAt: stamped, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationMagicLink}}, metadata)
	if err != nil {
		t.Fatal(err)
	}
	return record, validUntil
}

// TestIssuedSessionCurrentJudgesDatabaseStampsOnTheApplicationClock covers
// magic-link consume and delivery: the session is stamped on the database
// clock, which may lead this host's application clock.
func TestIssuedSessionCurrentJudgesDatabaseStampsOnTheApplicationClock(t *testing.T) {
	stamped := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	record, validUntil := databaseStampedMagicLinkSession(t, stamped)
	if !issuedSessionCurrent(record, validUntil, stamped.Add(-100*time.Millisecond)) {
		t.Fatal("app clock trailing the database stamp by 100ms denied")
	}
	if issuedSessionCurrent(record, validUntil, stamped.Add(-(identity.MaximumStampLead + time.Second))) {
		t.Fatal("stamp beyond the maximum lead admitted")
	}
	if issuedSessionCurrent(record, validUntil, validUntil) {
		t.Fatal("expired authentication admitted")
	}
}
