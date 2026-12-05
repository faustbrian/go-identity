package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func anonymizeOrganizationSelectionHistory(t *testing.T, edit func(*identity.FeatureCommandSpec, *CommandPlan)) (identity.CommandBinding, commandObservation) {
	t.Helper()
	return anonymizeSessionUpdateHistory(t, func(s *identity.FeatureCommandSpec, p *CommandPlan) {
		s.Operation.Owner = "organization"
		s.Operation.OperationID, s.Operation.SchemaID = "identity.organization.active-set", "organization-active-selection"
		s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
		p.Feature.Operation = s.Operation
		oldContributor := p.Feature.Contributor
		p.Feature.Contributor = ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}
		for i, contributor := range p.Contributors {
			if contributor == oldContributor {
				p.Contributors[i] = p.Feature.Contributor
			}
		}
		p.Audits[0].EventType = s.Operation.OperationID
		p.Audits[0].RetentionClass = "protected"
		p.Lifecycle.EventType = "session.organization_changed.v1"
		p.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{1}}
		p.Contributors = append(p.Contributors, ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1})
		if edit != nil {
			edit(s, p)
		}
	})
}

func TestAnonymizeOrganizationSelectionCustodyRequiresOriginalOwner(t *testing.T) {
	binding, original := anonymizeOrganizationSelectionHistory(t, nil)
	_, foreignContributor := anonymizeOrganizationSelectionHistory(t, func(_ *identity.FeatureCommandSpec, plan *CommandPlan) {
		old := plan.Feature.Contributor
		plan.Feature.Contributor.Version++
		for i, contributor := range plan.Contributors {
			if contributor == old {
				plan.Contributors[i] = plan.Feature.Contributor
			}
		}
	})
	origin, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, tc := range []struct {
		name          string
		history       commandObservation
		held, pending bool
		wantBound     bool
	}{
		{"exact organization owner", original, false, false, true},
		{"a different contributor version cannot supply original custody", foreignContributor, false, false, false},
		{"held", original, true, false, false},
		{"original unresolved", original, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &anonymizeSessionUpdateTx{observation: tc.history}
			if tc.pending {
				tx.observation.state = new("pending")
				tx.observation.result, tx.observation.resultVersion, tx.observation.class = nil, nil, nil
			}
			work := UserAnonymizeOrganizationSelectionWork{state: anonymizeSessionUpdateBorrow(origin, tx, binding, tc.held).state}
			got, err := work.CommittedSelection(t.Context(), binding.CommandID, binding.RecordID, 4, 5)
			if tc.wantBound {
				if got != binding || err != nil {
					t.Fatal("original organization-owned terminal binding was lost", err)
				}
			} else if err == nil || got != (identity.CommandBinding{}) {
				t.Fatal("retained data authorized disposal without exact committed custody", err)
			}
			if tc.held && tx.reads != 0 {
				t.Fatal("held selection touched the journal")
			}
			var pending identity.InProgressError
			if tc.pending && (!errors.As(err, &pending) || pending.CommandID != binding.CommandID || pending.RetryAfter <= 0) {
				t.Fatal("pending selection lost its retry state", err)
			}
		})
	}
}
