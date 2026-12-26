package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// ReconcileAbandonedPhoneResetCompletions settles one bounded page (limit
// 1..64) of phone password reset completions whose lease expired with no
// retry, rolling each back to an aborted terminal through a coordinator
// rebuilt from its retained binding. It is available whenever phone password
// reset is composed and owns no background work: the deployment schedules it,
// keeping the returned page's Next cursor and restarting from the zero cursor
// once More is false.
func (w WorkerSet) ReconcileAbandonedPhoneResetCompletions(ctx context.Context, after kernel.AbandonedFeatureCursor, limit int) (passwordpg.AbandonedCompletionReconcileResult, kernel.AbandonedFeaturePage, error) {
	s := w.state
	if s == nil {
		return passwordpg.AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, identity.UnavailableError{}
	}
	bounded, done, err := s.enterFeature(ctx, true)
	if err != nil {
		return passwordpg.AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, err
	}
	defer done()
	p := s.features.phonePasswordReset
	if p == nil || p.owner == nil {
		return passwordpg.AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, identity.UnavailableError{}
	}
	return p.owner.ReconcileAbandonedPhoneResetCompletions(bounded, after, limit)
}

// ReconcileAbandonedEmailOTPResetCompletions settles one bounded page (limit
// 1..64) of email OTP password reset completions whose lease expired with no
// retry, rolling each back to an aborted terminal. It is available whenever
// email OTP reset is composed and owns no background work: the deployment
// schedules it, keeping the returned page's Next cursor and restarting from
// the zero cursor once More is false.
func (w WorkerSet) ReconcileAbandonedEmailOTPResetCompletions(ctx context.Context, after kernel.AbandonedFeatureCursor, limit int) (passwordpg.AbandonedCompletionReconcileResult, kernel.AbandonedFeaturePage, error) {
	s := w.state
	if s == nil {
		return passwordpg.AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, identity.UnavailableError{}
	}
	bounded, done, err := s.enterFeature(ctx, true)
	if err != nil {
		return passwordpg.AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, err
	}
	defer done()
	p := s.features.emailOTPReset
	if p == nil || p.owner == nil {
		return passwordpg.AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, identity.UnavailableError{}
	}
	return p.owner.ReconcileAbandonedEmailOTPResetCompletions(bounded, after, limit)
}

// ReconcileAbandonedEmailOTPChanges settles one bounded page (limit 1..64)
// of email OTP primary change confirmations whose lease expired with no
// retry, rolling each back to an aborted terminal through the recovery-only
// coordinator. It is available whenever email OTP primary change is composed
// and owns no background work: the deployment schedules it, keeping the
// returned page's Next cursor and restarting from the zero cursor once More
// is false.
func (w WorkerSet) ReconcileAbandonedEmailOTPChanges(ctx context.Context, after kernel.AbandonedFeatureCursor, limit int) (otppg.AbandonedEmailChangeReconcileResult, kernel.AbandonedFeaturePage, error) {
	s := w.state
	if s == nil {
		return otppg.AbandonedEmailChangeReconcileResult{}, kernel.AbandonedFeaturePage{}, identity.UnavailableError{}
	}
	bounded, done, err := s.enterFeature(ctx, true)
	if err != nil {
		return otppg.AbandonedEmailChangeReconcileResult{}, kernel.AbandonedFeaturePage{}, err
	}
	defer done()
	e := s.features.email
	if e == nil || e.otpChange == nil {
		return otppg.AbandonedEmailChangeReconcileResult{}, kernel.AbandonedFeaturePage{}, identity.UnavailableError{}
	}
	return e.otpChange.ReconcileAbandonedEmailOTPChanges(bounded, after, limit)
}
