package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

// phoneOTPMFARecordFixture is an original phone SMS-code session record that
// then completed TOTP within the code's admission window.
func phoneOTPMFARecordFixture(t testing.TB, csrf bool) session.Session {
	t.Helper()
	base := otpRecordFixture(t, csrf)
	s, _ := base.Bindings()
	p, _ := base.OTPAuthentication().Bindings()
	p.AuthenticatedAt, p.ValidUntil = s.IssuedAt.Add(-time.Minute), s.IssuedAt.Add(time.Minute)
	primary, err := session.NewOTPAuthentication(p)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Authority.Bindings()
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/user", Version: 7}}
	s.Authority, err = session.NewAuthoritySnapshot(a)
	if err != nil {
		t.Fatal(err)
	}
	remember, _ := s.Remember.Bindings()
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: p.CommandID, ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: remember, VerifiedAt: s.IssuedAt, ValidUntil: p.ValidUntil})
	if err != nil {
		t.Fatal(err)
	}
	var record session.Session
	if csrf {
		record, err = session.NewSessionWithOTPMFAAndCSRF(s, primary, factor, base.CSRFState())
	} else {
		record, err = session.NewSessionWithOTPMFA(s, primary, factor)
	}
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestPhoneOTPMFARecordRoundTripsStorageAndFields(t *testing.T) {
	for _, csrf := range []bool{false, true} {
		original := phoneOTPMFARecordFixture(t, csrf)
		wire, _, err := encodeRecord(original)
		if err != nil {
			t.Fatal(err)
		}
		restored, err := decodeRecord(wire)
		if err != nil {
			t.Fatal("storage dropped phone OTP MFA provenance", err)
		}
		again, _, _ := encodeRecord(restored)
		if string(again) != string(wire) {
			t.Fatal("storage changed phone OTP MFA record")
		}
		gotOTP, _ := restored.OTPAuthentication().Bindings()
		wantOTP, _ := original.OTPAuthentication().Bindings()
		gotMFA, _ := restored.MFAAuthentication().Bindings()
		wantMFA, _ := original.MFAAuthentication().Bindings()
		if gotOTP != wantOTP || gotMFA != wantMFA {
			t.Fatal("storage substituted primary or factor")
		}
		s, _ := original.Bindings()
		fields, err := OriginalSessionFields(original)
		if err != nil {
			t.Fatal(err)
		}
		mapped, err := OriginalSessionFromFields(s.TenantID, s.UserID, fields)
		mappedMFA, _ := mapped.MFAAuthentication().Bindings()
		if err != nil || mappedMFA != wantMFA {
			t.Fatal("field mapping dropped phone OTP MFA provenance", err)
		}
	}
}

func TestPhoneOTPMFARecordMigrationIsThreeBoundedStages(t *testing.T) {
	history, err := (PhoneOTPMFARecordMigrationSource{Schema: "sessions", Version: 40, PreviousConstraint: "session_record_binding_v9"}).Load(context.Background())
	if err != nil || len(history) != 3 || history[0].Version() != 40 || history[2].Version() != 42 {
		t.Fatal("phone OTP MFA record history is not three versioned stages", err)
	}
	for _, step := range history {
		if !containsAll(step.UpSQL(), "lock_timeout='2s'", "session_record_binding_phone_otp_mfa_v1") {
			t.Fatal("stage lost bounded lock or replacement name", step.Name())
		}
	}
	if !containsAll(history[0].UpSQL(), "NOT VALID", "''33''", "''34''", "''phone''") {
		t.Fatal("expansion does not add the exact phone OTP MFA schemas")
	}
	for _, bad := range []PhoneOTPMFARecordMigrationSource{{Schema: "sessions", Version: 40, PreviousConstraint: "foreign"}, {Schema: "sessions", PreviousConstraint: "session_record_binding_v9"}, {Schema: "bad schema", Version: 40, PreviousConstraint: "session_record_binding_v9"}} {
		if _, err := bad.Load(context.Background()); err == nil {
			t.Fatal("invalid phone OTP MFA migration source accepted")
		}
	}
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	if _, err := (PhoneOTPMFARecordMigrationSource{Schema: "sessions", Version: 40, PreviousConstraint: "session_record_binding_v9"}).Load(cancelled); err == nil {
		t.Fatal("cancelled load produced history")
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}
