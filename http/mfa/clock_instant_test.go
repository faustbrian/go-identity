package mfahttp

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// databaseStampedTOTPSession builds a password-primary TOTP session whose
// IssuedAt, LastActivityAt and VerifiedAt stand for database-clock stamps.
func databaseStampedTOTPSession(t *testing.T, verified time.Time) (session.Session, session.MFAAuthenticationSpec, time.Time) {
	t.Helper()
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: 30 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	vector := session.AuthoritySnapshotSpec{}
	for i, binding := range []*session.AuthorityBinding{&vector.Global, &vector.Tenant, &vector.User, &vector.Identifier, &vector.Credential, &vector.SessionFamily, &vector.Session, &vector.Authorization} {
		*binding = session.AuthorityBinding{ScopeKey: string(rune('a' + i)), Version: 1}
	}
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 7}}
	authority, err := session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := remember.Bindings()
	spec := session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: "AwMDAwMDAwMDAwMDAwMDAw", ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: policy, VerifiedAt: verified, ValidUntil: verified.Add(time.Minute)}
	factor, err := session.NewMFAAuthentication(spec)
	if err != nil {
		t.Fatal(err)
	}
	primaryUntil := verified.Add(2 * time.Minute)
	proof := auth.Proof{ID: "AwMDAwMDAwMDAwMDAwMDAw", Tenant: "tenant", Subject: "user", Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: session.PasswordMFAPrimaryPurpose, Audience: "identity", IssuedAt: verified.Add(-4 * time.Minute), ExpiresAt: primaryUntil}
	record, err := session.NewSessionWithPasswordMFA(session.SessionSpec{SessionID: "session", FamilyID: "family", TenantID: "tenant", UserID: "user", Audience: "identity", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, IssuedAt: verified, LastActivityAt: verified,
		Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: proof, ProofVersion: 1, CredentialID: "password", CredentialVersion: 3}}, factor)
	if err != nil {
		t.Fatal(err)
	}
	return record, spec, primaryUntil
}

// TestCompletionFreshAtJudgesDatabaseStampsOnTheApplicationClock covers TOTP
// and recovery-code completion delivery: IssuedAt and VerifiedAt are stamped
// on the database clock, which may lead this host's application clock.
func TestCompletionFreshAtJudgesDatabaseStampsOnTheApplicationClock(t *testing.T) {
	verified := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	record, factor, primaryUntil := databaseStampedTOTPSession(t, verified)
	if !completionFreshAt(record, factor.ValidUntil, primaryUntil, verified.Add(-100*time.Millisecond)) {
		t.Fatal("app clock trailing the database verification by 100ms denied")
	}
	if !completionFreshAt(record, factor.ValidUntil, primaryUntil, verified.Add(2*time.Second)) {
		t.Fatal("app clock leading the database verification by 2s denied")
	}
	if completionFreshAt(record, factor.ValidUntil, primaryUntil, verified.Add(-(identity.MaximumStampLead + time.Second))) {
		t.Fatal("verification beyond the maximum lead admitted")
	}
	if completionFreshAt(record, factor.ValidUntil, primaryUntil, factor.ValidUntil) {
		t.Fatal("expired continuation admitted")
	}
}
