package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestSCIMStandaloneRetirementTerminalOutcome(t *testing.T) {
	precondition := TypedFeatureFailureError{Code: FeatureFailurePrecondition}
	for _, test := range []struct {
		name, state string
		outcome     identity.CommitOutcome
		err         error
		selected    bool
		want        bool
	}{
		{"legacy committed", "committed", identity.CommitOutcomeCommitted, nil, false, true},
		{"committed wrong outcome", "committed", identity.CommitOutcomeNotCommitted, nil, true, false},
		{"committed decode failure", "committed", identity.CommitOutcomeCommitted, identity.UnavailableError{}, true, false},
		{"precondition not selected", "aborted", identity.CommitOutcomeNotCommitted, precondition, false, false},
		{"selected exact precondition", "aborted", identity.CommitOutcomeNotCommitted, precondition, true, true},
		{"generic conflict", "aborted", identity.CommitOutcomeNotCommitted, identity.ConflictError{}, true, false},
		{"other typed conflict", "aborted", identity.CommitOutcomeNotCommitted, TypedFeatureFailureError{Code: FeatureFailureConflict}, true, false},
		{"missing result", "aborted", identity.CommitOutcomeInvalid, precondition, true, false},
		{"missing typed result", "aborted", identity.CommitOutcomeNotCommitted, nil, true, false},
		{"pending", "pending", identity.CommitOutcomeNotCommitted, precondition, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := allowsSCIMStandaloneRetirementTerminal(test.state, test.outcome, test.err, test.selected); got != test.want {
				t.Fatal("terminal custody selection did not match the retained outcome")
			}
		})
	}
}
