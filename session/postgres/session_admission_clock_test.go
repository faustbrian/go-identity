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

// passwordMFARecordWithLeadingProof builds a password MFA record as MFA
// completion does: the session is stamped on the database clock while the
// primary proof keeps the application stamp of the password step, which
// leads LastActivityAt by lead.
func passwordMFARecordWithLeadingProof(t *testing.T, lead time.Duration) (session.Session, session.SessionSpec, error) {
	t.Helper()
	original := magicLinkRecordFixture(t, false)
	s, _ := original.Bindings()
	p, _ := original.MagicLinkAuthentication().Bindings()
	s.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationVerified, ProofVersion: 1, CredentialID: "password", CredentialVersion: 3, Proof: auth.Proof{ID: auth.ProofID(p.CommandID), Tenant: string(s.TenantID), Subject: string(s.UserID), Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "identity.password.mfa-primary", Audience: s.Audience, IssuedAt: s.LastActivityAt.Add(lead), ExpiresAt: p.ValidUntil}}
	a, _ := s.Authority.Bindings()
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/user", Version: 7}}
	s.Authority, _ = session.NewAuthoritySnapshot(a)
	remember, _ := s.Remember.Bindings()
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: p.CommandID, ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: remember, VerifiedAt: s.IssuedAt, ValidUntil: p.ValidUntil})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFA(s, factor)
	return record, s, err
}

// RequireSession in the MFA completion transaction must admit the record it
// just built, whose primary proof leads LastActivityAt: the proof's
// authentication time is one of the stamps it judges across.
func TestRequireSessionAdmitsMFARecordWhoseProofLeadsLastActivity(t *testing.T) {
	record, s, err := passwordMFARecordWithLeadingProof(t, 100*time.Millisecond)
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

// Storage derives the persisted expiry through Session.RecordLifetime. An MFA
// record whose primary proof leads LastActivityAt by 100ms must store, with
// the expiry IssuedAt and LastActivityAt alone determine; a proof leading by
// more than identity.MaximumStampLead must be refused.
func TestStoredExpiryOfMFARecordWithLeadingProof(t *testing.T) {
	record, s, err := passwordMFARecordWithLeadingProof(t, 100*time.Millisecond)
	if err != nil {
		t.Fatal("MFA record with a leading primary proof refused", err)
	}
	_, expiry, err := encodeRecord(record)
	if err != nil {
		t.Fatal("MFA record with a leading primary proof did not store", err)
	}
	policy, _ := s.Remember.Bindings()
	want := s.IssuedAt.Add(policy.AbsoluteTTL)
	if idle := s.LastActivityAt.Add(policy.IdleTTL); idle.Before(want) {
		want = idle
	}
	if expiry != want.UTC().Format(storedTimeLayout) {
		t.Fatalf("stored expiry %s, want %s from IssuedAt and LastActivityAt", expiry, want.UTC().Format(storedTimeLayout))
	}
	far, _, err := passwordMFARecordWithLeadingProof(t, identity.MaximumStampLead+time.Millisecond)
	if err == nil {
		if _, _, err = encodeRecord(far); err == nil {
			t.Fatal("MFA record whose proof leads by more than the maximum stamp lead stored")
		}
	}
}
