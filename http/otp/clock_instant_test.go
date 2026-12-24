package otphttp

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// databaseStampedOTPSession builds an OTP session whose IssuedAt,
// LastActivityAt and AuthenticatedAt stand for database-clock stamps.
func databaseStampedOTPSession(t *testing.T, stamped time.Time) (session.Session, time.Time) {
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
	metadata, err := session.NewOTPAuthentication(session.OTPAuthenticationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "challenge", AttemptID: "AwMDAwMDAwMDAwMDAwMDAw",
		IdentifierID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentifierKind: identity.IdentifierEmail, IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: stamped, ValidUntil: validUntil})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithOTP(session.SessionSpec{SessionID: "session", FamilyID: "family", TenantID: "tenant", UserID: "user", Audience: "identity", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, IssuedAt: stamped, LastActivityAt: stamped, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationOTP}}, metadata)
	if err != nil {
		t.Fatal(err)
	}
	return record, validUntil
}

// TestIssuedSessionCurrentJudgesDatabaseStampsOnTheApplicationClock covers
// OTP sign-in delivery: the session is stamped on the database clock, which
// may lead this host's application clock.
func TestIssuedSessionCurrentJudgesDatabaseStampsOnTheApplicationClock(t *testing.T) {
	stamped := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	record, validUntil := databaseStampedOTPSession(t, stamped)
	if !current(issuedSessionCurrent(record, validUntil, stamped.Add(-2*time.Second))) {
		t.Fatal("app clock trailing the database stamp by 2s denied")
	}
	if !current(issuedSessionCurrent(record, validUntil, stamped.Add(100*time.Millisecond))) {
		t.Fatal("app clock leading the database stamp by 100ms denied")
	}
	if current(issuedSessionCurrent(record, validUntil, stamped.Add(-(identity.MaximumStampLead + time.Second)))) {
		t.Fatal("stamp beyond the maximum lead admitted")
	}
	if current(issuedSessionCurrent(record, validUntil, validUntil)) {
		t.Fatal("expired authentication admitted")
	}
}

func current(_ time.Time, ok bool) bool { return ok }
