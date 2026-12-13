package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// RequireFirstPasswordCommand checks original joint first-password custody for
// its exact registered native owner during OTP input admission, ApplyFeature or
// CheckFeatureCommit. Early admission uses only the coordinator's current
// original command and closed consuming plan; it gains no protected Apply
// identity, mutation permission, OTP verdict or freshness. Apply and final
// checks retain RequireFeatureExecutionCommand's existing phase restrictions.
// Generic features, reconstructed commands, foreign/returned handles and mixed
// phases deny. Rejection poisons usable Work. No IO, callbacks or renewal occur.
func (w Work) RequireFirstPasswordCommand(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) error {
	if err := w.usable(); err != nil {
		return err
	}
	if ctx == nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	binding, feature, lifecycle, err := w.FeatureScope(owner)
	spec, metadata := command.PasswordFirstSetFeature()
	_, _, _, custody := command.PasswordFirstSetCustody()
	if err != nil || !metadata || !custody || feature != FirstPasswordRegistration() ||
		spec.Binding != binding || spec.Operation != feature.Operation {
		return w.fail(ctx, invalidWork())
	}
	s := w.state
	early := s.featurePreparationCommand != nil || s.featurePreparationPlan != nil
	var plan *admittedKernelPlan
	if early {
		if s.featureApplying || s.featureCommitting || s.featureApplyCommand != nil || s.featureCommitCommand != nil ||
			s.featurePreparationCommand == nil || *s.featurePreparationCommand != command {
			return w.fail(ctx, invalidWork())
		}
		plan = s.featurePreparationPlan
	} else {
		if s.execution == nil || s.execution.reservation == nil {
			return w.fail(ctx, invalidWork())
		}
		plan = s.execution.reservation.plan
	}
	registry := &ContributorRegistry{state: s.registry}
	if plan == nil || plan.belongsTo(registry) != nil || plan.binding != binding || plan.feature == nil ||
		*plan.feature != feature || plan.lifecycle == nil || *plan.lifecycle != lifecycle ||
		!firstPasswordConsumptionPlan(plan.snapshot()) || plan.fingerprint == ([32]byte{}) || s.generation == 0 {
		return w.fail(ctx, invalidWork())
	}
	entry, err := registry.selectFeatureOperation(feature)
	if err != nil || !sameParticipant(entry.contributor, owner) {
		return w.fail(ctx, invalidWork())
	}
	if early {
		return nil
	}
	return w.RequireFeatureExecutionCommand(ctx, owner, command)
}
