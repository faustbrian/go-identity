package passwordpostgres

import (
	"context"
	"errors"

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

// AdminPasswordSetKeyExpiryResult counts one page of
// ExpireAbandonedAdminPasswordSetKeys. Expired keys were fenced (their
// sealed input erased with the fence under kernel
// EraseExpiredRequestInputs); Live ones are still before their deadline;
// Unknown ones lost their fence's commit acknowledgement or rollback, and a
// later pass re-reads them; Started ones gained a command meanwhile and stay
// with ordinary recovery; Unexpirable ones were refused, such as an input
// sealed before the deadline existed; Contended ones failed transiently. A
// same-key retry of an expired key conflicts: its fence is permanent.
type AdminPasswordSetKeyExpiryResult struct {
	Expired, Live, Unknown, Started, Unexpirable, Contended int
}

// ExpireAbandonedAdminPasswordSetKeys resolves, for a trusted worker, one
// page (limit 1..64) of keyed administrative password set requests whose
// command never started, resuming after the cursor. A key past its sealed
// preparation deadline gets the kernel's permanent expiry fence; none ever
// starts a set. Keep the returned cursor until More is false, then start
// again from the zero cursor.
func (s *KeyedAdminPasswordSetService) ExpireAbandonedAdminPasswordSetKeys(ctx context.Context, after kernel.ExpirableRequestKey, limit int) (AdminPasswordSetKeyExpiryResult, kernel.ExpirableRequestKeyPage, error) {
	if ctx == nil || !s.ready() {
		return AdminPasswordSetKeyExpiryResult{}, kernel.ExpirableRequestKeyPage{}, password.ErrPasswordWork
	}
	coordinator, phase, err := s.coordinator(nil)
	if err != nil {
		return AdminPasswordSetKeyExpiryResult{}, kernel.ExpirableRequestKeyPage{}, err
	}
	feature := adminPasswordSetRegistration()
	page, err := coordinator.SelectExpirableRequestKeys(ctx, feature, after, limit)
	if err != nil {
		return AdminPasswordSetKeyExpiryResult{}, kernel.ExpirableRequestKeyPage{}, err
	}
	var out AdminPasswordSetKeyExpiryResult
	for _, key := range page.Keys {
		result, err := coordinator.ExpireAbandonedRequestKey(ctx, key, feature, phase)
		countAdminPasswordSetKeyExpiry(&out, result, err)
	}
	return out, page, nil
}

// countAdminPasswordSetKeyExpiry adds one ExpireAbandonedRequestKey answer to
// its counter.
func countAdminPasswordSetKeyExpiry(out *AdminPasswordSetKeyExpiryResult, result identity.CommandResult, err error) {
	var forbidden identity.ForbiddenError
	var invalid identity.InvalidInputError
	switch {
	case err == nil && result.Outcome == identity.CommitOutcomeNotCommitted:
		out.Expired++
	case err == nil && result.Outcome == identity.CommitOutcomeInProgress:
		out.Started++
	case errors.As(err, new(identity.InProgressError)):
		out.Live++
	case errors.As(err, new(identity.UnknownCommitError)):
		out.Unknown++
	case errors.As(err, &forbidden) || errors.As(err, &invalid):
		out.Unexpirable++
	default:
		out.Contended++
	}
}
