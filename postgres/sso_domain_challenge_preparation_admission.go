package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// RequireSSODomainChallengePreparationCommand admits the original opaque issuer
// command only in its registered synchronous input-admission callback. It is a
// read-free custody fence for native session and organization checks before
// entropy. It grants no issuance, writes, receipt, disclosure or final authority;
// Apply and its final check must still use RequireSSODomainChallenge.
func (w Work) RequireSSODomainChallengePreparationCommand(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, intent SSODomainChallengeIntent) error {
	if err := w.usable(); err != nil {
		return err
	}
	s := w.state
	if ctx == nil || s.featureApplying || s.featureCommitting || s.featurePreparationCommand == nil ||
		*s.featurePreparationCommand != command || s.featurePreparationPlan == nil {
		return w.fail(s.ctx, invalidWork())
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	want := FeatureRegistration{Operation: SSODomainChallengeOperation(), Contributor: SSODomainChallengeDescriptor()}
	plan := s.featurePreparationPlan
	if err != nil || registration != want || plan.registry == nil || plan.registry != s.registry ||
		plan.binding != binding || plan.feature == nil || *plan.feature != registration ||
		plan.subjectType != "sso_domain_challenge" || s.subjectType != plan.subjectType ||
		plan.lifecycle == nil || *plan.lifecycle != lifecycle || lifecycle != SSODomainChallengeLifecycle(intent.Generation) {
		return w.fail(ctx, invalidWork())
	}
	registry := &ContributorRegistry{state: s.registry}
	entry, err := registry.selectFeatureOperation(registration)
	phase, native := entry.contributor.(FeatureInputAdmissionContributor)
	if err != nil || !native || !sameParticipant(phase, owner) {
		return w.fail(ctx, invalidWork())
	}
	got, valid := SSODomainChallengeCommandIntent(command)
	spec, _ := command.Feature()
	if !valid || binding != spec.Binding || got != intent {
		return w.fail(ctx, invalidPlan())
	}
	return nil
}
