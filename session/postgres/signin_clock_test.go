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

// trustedDeviceTimes returns the latest application stamp of the fixture and
// its earliest device or proof deadline.
func trustedDeviceTimes(t *testing.T, record session.Session) (time.Time, time.Time) {
	t.Helper()
	s, _ := record.Bindings()
	d, err := record.TrustedDeviceAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	stamp := s.IssuedAt
	for _, at := range []time.Time{s.LastActivityAt, s.Authentication.Proof.IssuedAt} {
		if at.After(stamp) {
			stamp = at
		}
	}
	deadline := d.ValidUntil
	if s.Authentication.Proof.ExpiresAt.Before(deadline) {
		deadline = s.Authentication.Proof.ExpiresAt
	}
	return stamp, deadline
}

func TestTrustedDeviceIssueTimeJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	record := trustedDeviceCompletionFixture(t)
	stamp, deadline := trustedDeviceTimes(t, record)
	far := deadline.Add(time.Hour)
	runIssueTimeCases(t, stamp, deadline, func(at time.Time) bool { return trustedDeviceIssueTimeValid(record, far, at) })
}

func TestTrustedDeviceIssueTimeJudgesTheContinuationDeadline(t *testing.T) {
	record := trustedDeviceCompletionFixture(t)
	stamp, deadline := trustedDeviceTimes(t, record)
	continuation := stamp.Add(deadline.Sub(stamp) / 2)
	runIssueTimeCases(t, stamp, continuation, func(at time.Time) bool { return trustedDeviceIssueTimeValid(record, continuation, at) })
}

// The reader's application clock judges an alias the database clock stamped,
// so the mirror cases apply: the application clock trails the database stamp.
func TestBearerAliasJudgesDatabaseStampsOnlyThroughTheBoundedLead(t *testing.T) {
	issued := time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)
	expires := issued.Add(time.Minute)
	runIssueTimeCases(t, issued, expires, func(start time.Time) bool { return bearerAliasTimeValid(start, issued, expires) })
}
