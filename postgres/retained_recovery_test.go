package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestRetainedRecoverySettlement(t *testing.T) {
	failure := errors.New("contributor rollback")
	for name, row := range map[string]struct {
		stored  bool
		outcome identity.CommitOutcome
		err     error
		settle  bool
		refused bool
	}{
		"live lease":                 {false, identity.CommitOutcomeInProgress, nil, false, false},
		"rolled back":                {false, identity.CommitOutcomeNotCommitted, nil, true, false},
		"rolled back with own error": {false, identity.CommitOutcomeNotCommitted, failure, true, false},
		"stored commit replayed":     {true, identity.CommitOutcomeCommitted, nil, true, false},
		"new commit refused":         {false, identity.CommitOutcomeCommitted, nil, false, true},
		"new commit with error":      {false, identity.CommitOutcomeCommitted, failure, false, true},
		"unknown outcome":            {false, identity.CommitOutcomeUnknown, nil, false, true},
		"failure without an outcome": {false, identity.CommitOutcome(0), failure, false, true},
	} {
		settle, err := retainedRecoverySettlement(row.stored, identity.CommandResult{Outcome: row.outcome}, row.err)
		if settle != row.settle || (err != nil) != row.refused {
			t.Error(name, settle, err)
		}
		if name == "new commit refused" && !errors.As(err, new(identity.ConflictError)) {
			t.Error("a new commit was not refused as a conflict", err)
		}
	}
}
