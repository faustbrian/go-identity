package valkey

import (
	"context"
	"slices"

	"github.com/faustbrian/go-identity/risk"
)

// history uses acknowledged original journal facts. It never calls Prepare,
// recovers raw subject inputs, recalculates intent or samples a new clock.
// The original aliases must still be retained by this native configuration.
func (l commandLayout) history(ctx context.Context, reader risk.VelocityJournalVerifier, lease risk.VelocityLease, history risk.VelocityHistory) (commandPlan, []risk.Counter, error) {
	b, err := reader.History(ctx, lease, history)
	if err != nil {
		return commandPlan{}, nil, err
	}
	scope, err := reader.Lease(lease)
	if err != nil {
		return commandPlan{}, nil, err
	}
	if b.Outcome != risk.VelocityHistoryCommitted && b.Outcome != risk.VelocityHistoryNotCommitted {
		return commandPlan{}, nil, ErrUnavailable
	}
	if l.replay.Namespace() != scope.Namespace || b.Namespace != scope.Namespace || b.Tenant != scope.Tenant {
		return commandPlan{}, nil, risk.ErrInvalidCounterCommand
	}
	binding := risk.CounterBinding{Tenant: b.Tenant, Operation: risk.Action(b.Operation), Phase: risk.Phase(b.Phase), PolicyVersion: b.PolicyVersion, PreparedAt: b.PreparedAt, Window: b.Window, Limit: b.Limit, Fingerprint: b.Fingerprint}
	for _, target := range b.Targets {
		binding.Targets = append(binding.Targets, risk.CounterTarget{Dimension: target.Dimension, Keys: slices.Clone(target.Keys)})
	}
	if err := l.admitsRecorded(binding); err != nil {
		return commandPlan{}, nil, err
	}
	plan, err := l.plan(binding, scope.Epoch, b.Attempt)
	if err != nil {
		return commandPlan{}, nil, err
	}
	var snapshot []risk.Counter
	// PostgreSQL stores snapshots by dimension, not policy rank. Address each
	// original snapshot to its target without altering its count or clock facts.
	for _, target := range b.Targets {
		for _, s := range b.Snapshot {
			if s.Kind == string(target.Dimension) {
				snapshot = append(snapshot, s)
			}
		}
	}
	return plan, snapshot, nil
}

// admitsRecorded checks original journal facts against this configuration:
// the policy could have prepared the binding's profile and dimension set under
// any flag setting (SSO discovery included while it is off), and this native
// configuration still retains every alias.
// It never calls Prepare or recalculates intent.
func (l commandLayout) admitsRecorded(b risk.CounterBinding) error {
	a, err := l.policy.AdmitHistory(b.Operation)
	if err != nil || b.PolicyVersion > a.PolicyVersion || b.Phase != a.Profile.Phase || b.Window != a.Profile.Window || b.Limit != a.Profile.Limit || !l.policy.AdmitsHistoryDimensions(b.Operation, b.Phase, targetDimensions(b.Targets)) {
		return risk.ErrInvalidCounterCommand
	}
	aliases := len(b.Targets[0].Keys)
	for _, target := range b.Targets {
		if len(target.Keys) != aliases {
			return risk.ErrInvalidCounterCommand
		}
		for _, key := range target.Keys {
			if !slices.ContainsFunc(l.keys, func(local risk.CounterDigestKey) bool { return local.Version() == key.Version }) {
				return risk.ErrInvalidCounterCommand
			}
		}
	}
	return nil
}
