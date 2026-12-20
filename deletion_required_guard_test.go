package identity

import "testing"

func TestDeletionResultExplicitInvalidAndUnknownValuesRemainDenied(t *testing.T) {
	for _, outcome := range []CommitOutcome{CommitOutcomeInvalid, CommitOutcome(255)} {
		if validDeletionResult(CommandResult{Binding: deletionIntent().Binding, Outcome: outcome}) {
			t.Fatal("invalid or unknown deletion outcome admitted")
		}
	}
}
