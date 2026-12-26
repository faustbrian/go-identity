package passwordpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// ReconcileAbandonedAdminPasswordSets settles, for a trusted worker, one
// bounded page (limit 1..64) of administrative password sets whose lease
// expired with no retry, resuming after the cursor, in one transaction. Its
// contributors recover from durable state alone (the replacement and the
// session revocation), so one coordinator serves every command, native or
// keyed. Each is rolled back to an aborted terminal (or replays one stored
// before the call); none commits a new effect. Keep the returned cursor
// until More is false, then start again from the zero cursor.
func (s *AdminPasswordSetService) ReconcileAbandonedAdminPasswordSets(ctx context.Context, after kernel.AbandonedFeatureCursor, limit int) (AbandonedCompletionReconcileResult, kernel.AbandonedFeaturePage, error) {
	if ctx == nil || s == nil || s.repository == nil {
		return AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, password.ErrPasswordWork
	}
	phase := &adminPasswordSetPhase{service: s}
	coordinator, _, err := s.coordinator(phase)
	if err != nil {
		return AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, err
	}
	return reconcileAbandonedCompletions(ctx, s.pool, s.c.Repository.MaximumDuration, sharedAbandonedCoordinator(coordinator),
		kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: identity.AdminPasswordSetOperation()}, after, limit)
}

// ReconcileAbandonedAdminPasswordSets settles abandoned administrative
// password sets through the native owner; a keyed command recovers from the
// same durable state, so no request key or retained input is opened.
func (s *KeyedAdminPasswordSetService) ReconcileAbandonedAdminPasswordSets(ctx context.Context, after kernel.AbandonedFeatureCursor, limit int) (AbandonedCompletionReconcileResult, kernel.AbandonedFeaturePage, error) {
	if !s.ready() {
		return AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, password.ErrPasswordWork
	}
	return s.native.ReconcileAbandonedAdminPasswordSets(ctx, after, limit)
}
