package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func TestIssueAdmissionJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	record, _, _ := identifierSessionFixture(t)
	s, _ := record.Bindings()
	s.Version = 1
	// The proof stamp is the latest application stamp, so the not-before
	// check that decides these cases is the proof's own.
	s.Authentication.Proof.IssuedAt = s.IssuedAt
	a, _ := s.Authority.Bindings()
	a.Session.Version = 1
	s.Authority, _ = session.NewAuthoritySnapshot(a)
	record, err := session.NewSession(s)
	if err != nil {
		t.Fatal(err)
	}
	b := revokeBinding()
	b.OperationID, b.SchemaID, b.RecordID = "identity.session.issue", "session-issue", s.SessionID
	native, err := session.NewIssueCommand(b, record)
	if err != nil {
		t.Fatal(err)
	}
	runIssueTimeCases(t, s.IssuedAt, s.Authentication.Proof.ExpiresAt, func(at time.Time) bool { return issueAdmissionTimeValid(native, at) })
}

func TestConsumedPreAuthJudgesIssuedAtOnlyThroughTheBoundedLead(t *testing.T) {
	issued := time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)
	record := testPreAuth(t, issued)
	s, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	runIssueTimeCases(t, issued, s.Binding.ExpiresAt, func(at time.Time) bool {
		return preAuthCheckOnDatabaseTime(record, s.Binding, s.Cookie, at)
	})
}

func TestTrustedDeviceIssueTimeJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	s, _ := testSession(t).Bindings()
	s.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	far := s.IssuedAt.Add(time.Hour)
	d := session.TrustedDeviceAuthenticationSpec{CheckedAt: s.IssuedAt, ValidUntil: far}
	runIssueTimeCases(t, s.IssuedAt, s.Authentication.Proof.ExpiresAt, func(at time.Time) bool {
		return trustedDeviceIssueTimeValid(s, d, far, at)
	})
}

func TestTrustedDeviceIssueTimeJudgesDeviceAndContinuationDeadlines(t *testing.T) {
	s, _ := testSession(t).Bindings()
	s.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	far := s.IssuedAt.Add(time.Hour)
	device := s.IssuedAt.Add(10 * time.Second)
	d := session.TrustedDeviceAuthenticationSpec{CheckedAt: s.IssuedAt, ValidUntil: device}
	runIssueTimeCases(t, s.IssuedAt, device, func(at time.Time) bool { return trustedDeviceIssueTimeValid(s, d, far, at) })
	d.ValidUntil = far
	runIssueTimeCases(t, s.IssuedAt, device, func(at time.Time) bool { return trustedDeviceIssueTimeValid(s, d, device, at) })
}

// The reader's application clock judges an alias the database clock stamped,
// so the mirror cases apply: the application clock trails the database stamp.
func TestBearerAliasJudgesDatabaseStampsOnlyThroughTheBoundedLead(t *testing.T) {
	issued := time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)
	expires := issued.Add(time.Minute)
	runIssueTimeCases(t, issued, expires, func(start time.Time) bool { return bearerAliasTimeValid(start, issued, expires) })
}
