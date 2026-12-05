package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func anonymizeSessionRotationHistory(t *testing.T, edit func(*identity.FeatureCommandSpec, *CommandPlan)) (identity.CommandBinding, commandObservation) {
	t.Helper()
	return anonymizeSessionUpdateHistory(t, func(s *identity.FeatureCommandSpec, p *CommandPlan) {
		s.Operation.OperationID, s.Operation.SchemaID = "identity.session.refresh", "session-refresh"
		s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
		p.Feature.Operation = s.Operation
		p.Audits[0].EventType = s.Operation.OperationID
		p.Lifecycle.EventType = "session.rotated.v1"
		if edit != nil {
			edit(s, p)
		}
	})
}

func TestUserAnonymizeSessionRotationCustodyRecoversOnlyExactTerminalHistory(t *testing.T) {
	binding, rotation := anonymizeSessionRotationHistory(t, nil)
	_, update := anonymizeSessionUpdateHistory(t, nil)
	_, otherEvent := anonymizeSessionRotationHistory(t, func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
		p.Lifecycle.EventType = "session.updated.v1"
	})
	origin, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, tc := range []struct {
		name             string
		history          commandObservation
		held, pending    bool
		before, after    uint64
		wantBound        bool
		wantHistoryReads int
	}{
		{"exact terminal", rotation, false, false, 4, 5, true, 1},
		{"same borrower but update command", update, false, false, 4, 5, false, 1},
		{"other lifecycle", otherEvent, false, false, 4, 5, false, 1},
		{"wrong successor", rotation, false, false, 5, 6, false, 1},
		{"pending original", rotation, false, true, 4, 5, false, 1},
		{"held", rotation, true, false, 4, 5, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &anonymizeSessionUpdateTx{observation: tc.history}
			if tc.pending {
				tx.observation.state = new("pending")
				tx.observation.result, tx.observation.resultVersion, tx.observation.class = nil, nil, nil
			}
			work := UserAnonymizeSessionRotationWork{state: anonymizeSessionUpdateBorrow(origin, tx, binding, tc.held).state}
			got, err := work.CommittedRotation(t.Context(), binding.CommandID, binding.RecordID, tc.before, tc.after)
			if tc.wantBound {
				if got != binding || err != nil {
					t.Fatal("original committed rotation binding unavailable", err)
				}
			} else if err == nil || got != (identity.CommandBinding{}) {
				t.Fatal("nonmatching or incomplete history returned terminal custody", err)
			}
			if tc.pending {
				var pending identity.InProgressError
				if !errors.As(err, &pending) || pending.CommandID != binding.CommandID || pending.RetryAfter <= 0 {
					t.Fatal("pending original outcome was not distinguished from corrupt or aborted history", err)
				}
			}
			if tx.reads != tc.wantHistoryReads {
				t.Fatal("custody read outside its held or finite scope", tx.reads)
			}
		})
	}
}
