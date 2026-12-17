package postgres

import (
	"testing"
	"time"
)

// The caller stamps a provider session on its application clock. A database
// clock trailing that stamp within the bounded lead must not deny the new
// session, while the proof and session deadlines stay on database time.
func TestProviderSigninIssueTimeJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	record := testSession(t)
	s, _ := record.Bindings()
	runIssueTimeCases(t, s.IssuedAt, s.Authentication.Proof.ExpiresAt, func(at time.Time) bool { return providerSigninIssueTimeValid(record, at) })
}
