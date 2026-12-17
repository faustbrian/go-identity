package session

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

// beyondLead is the first app-clock lag the cross-clock judgement refuses.
const beyondLead = identity.MaximumStampLead + time.Second

// clockRecordSpec returns a single-factor base spec whose IssuedAt and
// LastActivityAt stand for database-clock stamps at the returned instant.
func clockRecordSpec(t *testing.T, factor bool) (SessionSpec, time.Time) {
	t.Helper()
	spec, _ := passwordMFARecordFixture(t)
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	if !factor {
		vector.Factor = OptionalAuthorityBinding{}
	}
	if spec.Authority, err = NewAuthoritySnapshot(vector); err != nil {
		t.Fatal(err)
	}
	return spec, spec.IssuedAt
}

func otpClockRecord(t *testing.T) (Session, OTPAuthenticationSpec) {
	t.Helper()
	spec, stamped := clockRecordSpec(t, false)
	spec.Authentication = AuthenticationMetadata{Kind: AuthenticationOTP}
	p := OTPAuthenticationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "challenge", AttemptID: "AwMDAwMDAwMDAwMDAwMDAw",
		IdentifierID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentifierKind: identity.IdentifierEmail, IdentifierVersion: 3, VerificationVersion: 4,
		AuthenticatedAt: stamped, ValidUntil: stamped.Add(time.Minute)}
	metadata, err := NewOTPAuthentication(p)
	if err != nil {
		t.Fatal(err)
	}
	record, err := NewSessionWithOTP(spec, metadata)
	if err != nil {
		t.Fatal(err)
	}
	return record, p
}

func magicLinkClockRecord(t *testing.T) (Session, MagicLinkAuthenticationSpec) {
	t.Helper()
	spec, stamped := clockRecordSpec(t, false)
	spec.Authentication = AuthenticationMetadata{Kind: AuthenticationMagicLink}
	p := MagicLinkAuthenticationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", RequestCommandID: "AgICAgICAgICAgICAgICAg", CapabilityID: "AwMDAwMDAwMDAwMDAwMDAw",
		IdentifierID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentifierVersion: 3, VerificationVersion: 4, AuthenticatedAt: stamped, ValidUntil: stamped.Add(time.Minute)}
	metadata, err := NewMagicLinkAuthentication(p)
	if err != nil {
		t.Fatal(err)
	}
	record, err := NewSessionWithMagicLink(spec, metadata)
	if err != nil {
		t.Fatal(err)
	}
	return record, p
}

func oauthClockRecord(t *testing.T) (Session, auth.Proof) {
	t.Helper()
	spec, stamped := clockRecordSpec(t, true)
	spec.Authentication.Proof.Method, spec.Authentication.Proof.Purpose = "oauth", "session-issue"
	spec.Authentication.Proof.IssuedAt, spec.Authentication.Proof.ExpiresAt = stamped, stamped.Add(time.Minute)
	record, err := NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	return record, spec.Authentication.Proof
}

func TestOTPIssuanceJudgesDatabaseStampsOnTheApplicationClock(t *testing.T) {
	record, p := otpClockRecord(t)
	if err := validateOTPIssuanceAt(record, p.AuthenticatedAt.Add(-100*time.Millisecond)); err != nil {
		t.Fatal("app clock trailing the database authentication by 100ms denied", err)
	}
	if err := validateOTPIssuanceAt(record, p.AuthenticatedAt.Add(-beyondLead)); err == nil {
		t.Fatal("authentication beyond the maximum lead admitted")
	}
	if err := validateOTPIssuanceAt(record, p.ValidUntil); err == nil {
		t.Fatal("expired OTP authentication admitted")
	}
}

func TestMagicLinkIssuanceJudgesDatabaseStampsOnTheApplicationClock(t *testing.T) {
	record, p := magicLinkClockRecord(t)
	if err := validateMagicLinkIssuanceAt(record, p.AuthenticatedAt.Add(-100*time.Millisecond)); err != nil {
		t.Fatal("app clock trailing the database authentication by 100ms denied", err)
	}
	if err := validateMagicLinkIssuanceAt(record, p.AuthenticatedAt.Add(-beyondLead)); err == nil {
		t.Fatal("authentication beyond the maximum lead admitted")
	}
	if err := validateMagicLinkIssuanceAt(record, p.ValidUntil); err == nil {
		t.Fatal("expired magic-link authentication admitted")
	}
}

func TestOAuthIssuanceJudgesDatabaseStampsOnTheApplicationClock(t *testing.T) {
	record, proof := oauthClockRecord(t)
	if err := validateOAuthIssuanceAt(record, proof.IssuedAt.Add(-100*time.Millisecond)); err != nil {
		t.Fatal("app clock trailing the database proof by 100ms denied", err)
	}
	if err := validateOAuthIssuanceAt(record, proof.IssuedAt.Add(-beyondLead)); err == nil {
		t.Fatal("proof beyond the maximum lead admitted")
	}
	if err := validateOAuthIssuanceAt(record, proof.ExpiresAt); err == nil {
		t.Fatal("expired OAuth proof admitted")
	}
}

// TestPasswordMFARecordOrdersFactorAfterPrimaryAcrossClocks covers the record
// shape: the database clock stamps the TOTP verification and the application
// clock stamps the password primary, which may lead it.
func TestPasswordMFARecordOrdersFactorAfterPrimaryAcrossClocks(t *testing.T) {
	for name, lead := range map[string]time.Duration{"100ms": 100 * time.Millisecond, "beyond lead": beyondLead} {
		t.Run(name, func(t *testing.T) {
			spec, factor := passwordMFARecordFixture(t)
			m, _ := factor.Bindings()
			spec.Authentication.Proof.IssuedAt = m.VerifiedAt.Add(lead)
			_, err := newSessionWithMFA(spec, OTPAuthentication{}, MagicLinkAuthentication{}, factor)
			if lead == beyondLead && err == nil {
				t.Fatal("primary beyond the maximum lead admitted")
			}
			if lead != beyondLead && err != nil {
				t.Fatal("primary leading the database verification by 100ms denied", err)
			}
		})
	}
}

func TestStatelessViewOrdersDatabaseSessionStartAcrossClocks(t *testing.T) {
	start := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	expires := start.Add(time.Minute)
	if !statelessStampsValidAt(start, start, start.Add(-100*time.Millisecond), start.Add(-50*time.Millisecond), expires) {
		t.Fatal("session start leading the binding clock by 100ms denied")
	}
	if statelessStampsValidAt(start, start, start.Add(-beyondLead), start.Add(-beyondLead), expires) {
		t.Fatal("session start beyond the maximum lead admitted")
	}
	if statelessStampsValidAt(start, start, start, expires, expires) {
		t.Fatal("expired stateless view admitted")
	}
}

// TestLifetimeAcrossClocksJudgesSessionsAfterGet covers the reads after Get on
// the authenticated-request path (stateless offline view, bearer issuance,
// rotation, update, transfer, revoke-set, selection, admin revoke and session
// list): Get admits a session whose database-stamped IssuedAt leads the
// application clock, so each later read judges it the same way.
func TestLifetimeAcrossClocksJudgesSessionsAfterGet(t *testing.T) {
	record, p := otpClockRecord(t)
	stamped := p.AuthenticatedAt
	life, err := record.lifetimeAcrossClocks(stamped.Add(-100 * time.Millisecond))
	if err != nil {
		t.Fatal("app clock trailing the database stamp by 100ms denied", err)
	}
	if at, err := record.DeadlineInstant(stamped.Add(-100 * time.Millisecond)); err != nil || !at.Equal(stamped) {
		t.Fatal("session instant not judged at the leading stamp", at, err)
	}
	if _, err := record.lifetimeAcrossClocks(stamped.Add(-beyondLead)); err == nil {
		t.Fatal("stamp beyond the maximum lead admitted")
	}
	if _, err := record.lifetimeAcrossClocks(life.ExpiresAt); err == nil {
		t.Fatal("expired session admitted")
	}
}
