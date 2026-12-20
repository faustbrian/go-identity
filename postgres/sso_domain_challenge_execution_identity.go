package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// SSODomainChallengeExecutionIdentity returns the existing reservation tuple to
// this exact native challenge owner during Apply or its synchronous final check.
// The original opaque command and sealed intent must still match. This does not
// authenticate a session, renew authority or authorize receipt/disclosure; it
// only correlates the owner's existing generation fence with the live journal.
// Admission and returned invocations cannot use it. No IO or callbacks run.
func (w Work) SSODomainChallengeExecutionIdentity(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, intent SSODomainChallengeIntent) (identity.CommandBinding, [32]byte, uint64, error) {
	if err := w.RequireSSODomainChallenge(ctx, owner, command, intent); err != nil {
		return identity.CommandBinding{}, [32]byte{}, 0, err
	}
	binding, feature, _, err := w.FeatureScope(owner)
	if err != nil || w.state.generation == 0 || w.state.execution == nil || w.state.execution.reservation == nil {
		return identity.CommandBinding{}, [32]byte{}, 0, w.fail(ctx, invalidWork())
	}
	reservation := w.state.execution.reservation
	plan := reservation.plan
	// Retain FeatureCommandIdentity's reservation invariants without widening
	// its Apply-only contract for any other feature or phase.
	if plan == nil || plan.binding != binding || plan.feature == nil || *plan.feature != feature ||
		plan.fingerprint == ([32]byte{}) || reservation.journal.generation != w.state.generation {
		return identity.CommandBinding{}, [32]byte{}, 0, w.fail(ctx, invalidWork())
	}
	return binding, plan.fingerprint, w.state.generation, nil
}
