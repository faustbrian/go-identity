package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// StageSessionIssuanceSubject marks the actual selected user's session
// insertion for the existing terminal lifecycle-position update. The trusted
// native session owner calls it after persisting the session and its retained
// issuance evidence in the same Work. The marker is not authority to write a
// session or publish an event, and never changes the original command, audit,
// or outbox subject. With tracking disabled it has no effect.
func (w Work) StageSessionIssuanceSubject(ctx context.Context, binding identity.CommandBinding, tenant identity.TenantID, subject identity.UserID) error {
	if err := w.usable(); err != nil {
		return err
	}
	s := w.state
	if s.execution == nil || s.execution.coordinator == nil {
		return w.fail(s.ctx, invalidWork())
	}
	if !s.execution.coordinator.trackLifecyclePositions {
		return nil
	}
	if s.featureApplyCommand == nil || s.featureCommitting || s.lifecycle == nil || binding != s.binding || tenant != binding.TenantID || s.issuedSessionPositionSubject != "" {
		return w.fail(s.ctx, invalidLifecycle())
	}
	if err := w.RequireFeatureCommand(ctx, s.featureInvocation, *s.featureApplyCommand); err != nil {
		return err
	}
	if _, err := identity.ParseIdentifierID(string(subject)); err != nil {
		return w.fail(s.ctx, invalidLifecycle())
	}
	s.issuedSessionPositionSubject = subject
	return nil
}
