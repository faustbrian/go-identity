package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

type issueTimeCase struct {
	name     string
	database time.Time
	valid    bool
}

// issueTimeCases checks one issue-time decision against a database clock
// that trails the latest application stamp within and beyond the bounded
// lead, and against the earliest database-time deadline.
func issueTimeCases(stamp, deadline time.Time) []issueTimeCase {
	return []issueTimeCase{
		{"database trails the application stamp", stamp.Add(-100 * time.Millisecond), true},
		{"database trails beyond the maximum lead", stamp.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"database at the application stamp", stamp, true},
		{"database just before the deadline", deadline.Add(-time.Nanosecond), true},
		{"database at the deadline", deadline, false},
	}
}

func runIssueTimeCases(t *testing.T, stamp, deadline time.Time, valid func(time.Time) bool) {
	t.Helper()
	for _, tc := range issueTimeCases(stamp, deadline) {
		t.Run(tc.name, func(t *testing.T) {
			if got := valid(tc.database); got != tc.valid {
				t.Fatalf("valid=%v, want %v", got, tc.valid)
			}
		})
	}
}

func TestPasswordIssueTimeJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	record := testSession(t)
	s, _ := record.Bindings()
	runIssueTimeCases(t, s.IssuedAt, s.Authentication.Proof.ExpiresAt, func(at time.Time) bool { return passwordIssueTimeValid(record, at) })
}

func TestOTPIssueTimeJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	record := otpRecordFixture(t, false)
	s, _ := record.Bindings()
	p, _ := record.OTPAuthentication().Bindings()
	runIssueTimeCases(t, s.IssuedAt, p.ValidUntil, func(at time.Time) bool { return otpIssueTimeValid(record, at) })
}

func TestMagicLinkIssueTimeJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	record := magicLinkRecordFixture(t, false)
	s, _ := record.Bindings()
	p, _ := record.MagicLinkAuthentication().Bindings()
	runIssueTimeCases(t, s.IssuedAt, p.ValidUntil, func(at time.Time) bool { return magicLinkIssueTimeValid(record, at) })
}

func TestMFAIssueTimeJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	original := magicLinkRecordFixture(t, false)
	s, _ := original.Bindings()
	primary := original.MagicLinkAuthentication()
	p, _ := primary.Bindings()
	a, _ := s.Authority.Bindings()
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/user", Version: 7}}
	s.Authority, _ = session.NewAuthoritySnapshot(a)
	remember, _ := s.Remember.Bindings()
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: p.CommandID, ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: remember, VerifiedAt: s.IssuedAt, ValidUntil: p.ValidUntil})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithMagicLinkMFA(s, primary, factor)
	if err != nil {
		t.Fatal(err)
	}
	runIssueTimeCases(t, s.IssuedAt, p.ValidUntil, func(at time.Time) bool {
		return mfaIssueTimeValid(record, at, session.PasswordMFAPrimaryPurpose)
	})
}

func TestUpgradeIssueTimeJudgesOnlyTheWindowOnDatabaseTime(t *testing.T) {
	issued := time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)
	until := issued.Add(20 * time.Second)
	runIssueTimeCases(t, issued, until, func(at time.Time) bool { return upgradeIssueTimeValid(issued, until, at) })
}
