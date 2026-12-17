package postgres

import (
	"context"
	identity "github.com/faustbrian/go-identity"
	"reflect"
)

// RequireFeatureCommand admits only the unchanged command supplied to this
// exact registered participant's synchronous Apply invocation. Ordinary copies
// retain custody; reconstructed commands do not, even with identical fields.
// This bounded local guard performs no IO, callback or fingerprint renewal.
// It does not authenticate credentials or authorize effects. Nil/cancelled
// contexts and foreign, admission-only or returned invocations deny. Rejection
// poisons usable Work so ignoring the error cannot commit earlier effects.
func (w Work) RequireFeatureCommand(ctx context.Context, p FeatureExecutionContributor, command identity.Command) error {
	if err := w.usable(); err != nil {
		return err
	}
	if ctx == nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	if _, _, _, err := w.FeatureCommandIdentity(p); err != nil || w.state.featureApplyCommand == nil || *w.state.featureApplyCommand != command {
		return w.fail(ctx, invalidWork())
	}
	return nil
}

// RequireFeatureExecutionCommand verifies the original opaque command during
// the registered participant's synchronous ApplyFeature or CheckFeatureCommit
// callback. No other phase may use it. It does not disclose command identity,
// authorize effects or refresh proof; use RequireFeatureCommand for guards
// that must remain apply-only. A rejection poisons usable Work.
func (w Work) RequireFeatureExecutionCommand(ctx context.Context, p FeatureExecutionContributor, command identity.Command) error {
	if err := w.usable(); err != nil {
		return err
	}
	if w.state.featureApplying && !w.state.featureCommitting {
		return w.RequireFeatureCommand(ctx, p, command)
	}
	if ctx == nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	if _, _, _, err := w.FeatureScope(p); err != nil || !w.state.featureCommitting || w.state.featureApplying ||
		w.state.featureCommitCommand == nil || *w.state.featureCommitCommand != command {
		return w.fail(ctx, invalidWork())
	}
	return nil
}

// FeatureScope lets a native adapter verify that this exact comparable instance
// is the coordinator's currently invoked feature participant. It returns owned
// frozen scope/schema/version declarations, not policy or proof admission.
// Zero, foreign, closed, expired and post-invocation handles fail. Descriptor
// equality alone is insufficient. No contributor methods, IO or callbacks run.
// This guard does not authorize raw SQL, closure or retaining Work; trusted
// adapters remain responsible for their owned schema and complete validation.
func (w Work) FeatureScope(p FeatureExecutionContributor) (identity.CommandBinding, FeatureRegistration, LifecyclePlan, error) {
	if w.usable() != nil || w.state.feature == nil || !sameParticipant(w.state.featureInvocation, p) {
		return identity.CommandBinding{}, FeatureRegistration{}, LifecyclePlan{}, invalidWork()
	}
	if w.state.lifecycle == nil {
		if breakGlassAuditOnlySelected(w.state.feature) || privacyDownloadAuditOnlySelected(w.state.feature) || privacyExportCancellationSelected(w.state.feature) || auditExportSelected(w.state.feature) || scimManagedReconcileDryRunSelected(w.state.feature) || scimManagedReconcileWithdrawalSelected(w.state.feature) || scimManagedReconcileApplySelected(w.state.feature) || oauthAccountAccessTokenSelected(w.state.feature) || sessionBearerSelected(w.state.feature) {
			return w.state.binding, *w.state.feature, LifecyclePlan{}, nil
		}
		if w.state.execution != nil && w.state.execution.reservation != nil && w.state.execution.reservation.plan != nil && w.state.execution.reservation.plan.scimBulkDenial != 0 {
			return w.state.binding, *w.state.feature, LifecyclePlan{}, nil
		}
		return identity.CommandBinding{}, FeatureRegistration{}, LifecyclePlan{}, invalidWork()
	}
	return w.state.binding, *w.state.feature, w.state.lifecycle.plan, nil
}

// FeatureCommandIdentity returns the original frozen command binding, keyed
// fingerprint and reservation generation during this exact participant's Apply
// invocation. Admission-only, foreign, expired and returned handles deny without
// IO. The owned copies correlate native transactional effects; they are neither
// authentication proof nor a renewable validity lease. Do not log this tuple.
func (w Work) FeatureCommandIdentity(p FeatureExecutionContributor) (identity.CommandBinding, [32]byte, uint64, error) {
	b, feature, _, err := w.FeatureScope(p)
	if err != nil || !w.state.featureApplying || w.state.generation == 0 || w.state.execution == nil || w.state.execution.reservation == nil {
		return identity.CommandBinding{}, [32]byte{}, 0, invalidWork()
	}
	r := w.state.execution.reservation
	plan := r.plan
	if plan == nil || plan.binding != b || plan.feature == nil || *plan.feature != feature || plan.fingerprint == ([32]byte{}) || r.journal.generation != w.state.generation {
		return identity.CommandBinding{}, [32]byte{}, 0, invalidWork()
	}
	return b, plan.fingerprint, w.state.generation, nil
}

// FeatureScope verifies the exact native participant during its recovery-only
// invocation and returns its original frozen transition. It cannot reconstruct
// success from current state or grant mutation/transaction ownership. Nil,
// noncomparable or foreign instances and expired invocations fail without IO.
func (w RecoveryWork) FeatureScope(p FeatureExecutionContributor) (identity.CommandBinding, FeatureRegistration, LifecyclePlan, error) {
	if w.usable() != nil || w.state.plan.feature == nil || w.state.entry.descriptor != w.state.plan.feature.Contributor || !sameParticipant(w.state.entry.contributor, p) {
		return identity.CommandBinding{}, FeatureRegistration{}, LifecyclePlan{}, invalidWork()
	}
	if w.state.plan.lifecycle == nil {
		if privacyDownloadAuditOnlySelected(w.state.plan.feature) && w.state.plan.privacyDownloadGeneration != 0 ||
			privacyExportCancellationSelected(w.state.plan.feature) && w.state.plan.privacyExportCancellationVersion != 0 ||
			scimManagedReconcileDryRunSelected(w.state.plan.feature) && w.state.plan.scimReconcileDryRunVersion != 0 ||
			scimManagedReconcileWithdrawalSelected(w.state.plan.feature) && validSCIMManagedReconcileWithdrawalPlan(w.state.plan.binding, w.state.plan.snapshot()) ||
			scimManagedReconcileApplySelected(w.state.plan.feature) && w.state.plan.scimReconcileApply != nil ||
			oauthAccountAccessTokenSelected(w.state.plan.feature) && w.state.plan.oauthAccountAccessTokenGeneration != 0 ||
			sessionBearerSelected(w.state.plan.feature) && w.state.plan.sessionBearerSourceVersion != 0 {
			return w.state.plan.binding, *w.state.plan.feature, LifecyclePlan{}, nil
		}
		return identity.CommandBinding{}, FeatureRegistration{}, LifecyclePlan{}, invalidWork()
	}
	return w.state.plan.binding, *w.state.plan.feature, *w.state.plan.lifecycle, nil
}

func sameParticipant(a, b Contributor) bool {
	if a == nil || b == nil {
		return false
	}
	// Reject noncomparable implementations rather than panicking on an interface
	// comparison or accepting a compile-time descriptor as instance authority.
	av, bv := reflect.ValueOf(a), reflect.ValueOf(b)
	return av.Comparable() && bv.Comparable() && !nilQueryDependency(a) && !nilQueryDependency(b) && a == b
}
