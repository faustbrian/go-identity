package postgres

import (
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// RequireSession reads database time after locking, while the application
// clock stamped IssuedAt and LastActivityAt. A database clock trailing those
// stamps within the bounded lead must not deny a session issued moments ago,
// a stamp beyond that lead must, and idle and absolute expiry must still be
// decided on database time.
func TestRequireSessionJudgesStampsOnlyThroughTheBoundedLead(t *testing.T) {
	record := testSession(t)
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	wire, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := record.Lifetime(spec.LastActivityAt)
	if err != nil {
		t.Fatal(err)
	}
	stamp := spec.LastActivityAt
	for _, tc := range []struct {
		name     string
		database time.Time
		live     bool
	}{
		{"database trails the application stamp", stamp.Add(-100 * time.Millisecond), true},
		{"database trails by the maximum lead", stamp.Add(-identity.MaximumStampLead), true},
		{"database trails beyond the maximum lead", stamp.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"database at the application stamp", stamp, true},
		{"database just before expiry", lifetime.ExpiresAt.Add(-time.Nanosecond), true},
		{"database at expiry", lifetime.ExpiresAt, false},
		{"database after expiry", lifetime.ExpiresAt.Add(time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := skewedAdmissionQuery{record: []byte(wire), database: tc.database}
			err := RequireSession(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, record)
			if (err == nil) != tc.live {
				t.Fatalf("live=%v, want %v: %v", err == nil, tc.live, err)
			}
			if !tc.live && !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("denial is not Forbidden", err)
			}
		})
	}
}

// A password MFA completion stamps the session on the database clock while
// the primary proof keeps the application stamp of the password step, which
// may lead it. RequireSession in the same transaction must admit that record:
// the proof's authentication time is one of the stamps it judges across.
func TestRequireSessionAdmitsMFARecordWhoseProofLeadsLastActivity(t *testing.T) {
	original := magicLinkRecordFixture(t, false)
	s, _ := original.Bindings()
	p, _ := original.MagicLinkAuthentication().Bindings()
	s.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationVerified, ProofVersion: 1, CredentialID: "password", CredentialVersion: 3, Proof: auth.Proof{ID: auth.ProofID(p.CommandID), Tenant: string(s.TenantID), Subject: string(s.UserID), Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "identity.password.mfa-primary", Audience: s.Audience, IssuedAt: s.LastActivityAt.Add(100 * time.Millisecond), ExpiresAt: p.ValidUntil}}
	a, _ := s.Authority.Bindings()
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/user", Version: 7}}
	s.Authority, _ = session.NewAuthoritySnapshot(a)
	remember, _ := s.Remember.Bindings()
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: p.CommandID, ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: remember, VerifiedAt: s.IssuedAt, ValidUntil: p.ValidUntil})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFA(s, factor)
	if err != nil {
		t.Fatal("MFA record with a leading primary proof refused", err)
	}
	wire, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	q := skewedAdmissionQuery{record: []byte(wire), database: s.LastActivityAt}
	if err := RequireSession(t.Context(), q, Config{Schema: "session_store", MaximumDuration: time.Second}, record); err != nil {
		t.Fatal("RequireSession denied an MFA record whose proof leads LastActivityAt", err)
	}
}
