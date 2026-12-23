package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// TestPlatformInitOutcomeMapsJournaledAborts pins the outcome mapping: a
// journaled cancellation is Cancelled, a journaled outage Unavailable, on the
// first call and on a same-key retry that reads the terminal record; a result
// that is not definite stays an unknown commit.
func TestPlatformInitOutcomeMapsJournaledAborts(t *testing.T) {
	binding := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "control-plane", UserID: "root", ActorID: "deployer", OperationID: platformInitializeAction}
	q := &platformInitPhase{binding: binding, action: platformInitializeAction}
	operation := platformInitializeOperation()
	record := CommandRecord{Binding: binding, Outcome: identity.CommitOutcomeNotCommitted, Feature: &operation}
	for name, c := range map[string]struct {
		err  error
		want func(error) bool
	}{
		"cancelled":   {identity.CancelledError{}, func(err error) bool { return errors.As(err, new(identity.CancelledError)) }},
		"unavailable": {identity.UnavailableError{}, func(err error) bool { return errors.As(err, new(identity.UnavailableError)) }},
	} {
		if err := q.outcome(context.Background(), identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeNotCommitted}, c.err); !c.want(err) {
			t.Fatal(name, "first call", err)
		}
		if err := q.terminal(context.Background(), record, c.err); !c.want(err) {
			t.Fatal(name, "retry", err)
		}
	}
	for name, outcome := range map[string]identity.CommitOutcome{"unknown": identity.CommitOutcomeUnknown, "in progress": identity.CommitOutcomeInProgress} {
		if err := q.outcome(context.Background(), identity.CommandResult{Binding: binding, Outcome: outcome}, identity.UnavailableError{}); !errors.As(err, new(identity.UnknownCommitError)) {
			t.Fatal(name, err)
		}
	}
}
