package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
)

// RequireAdminMFARecoveryIssuePreparationCommand admits only the exact issue
// command in its registered synchronous preparation callback. Native adapters
// use this read-free fence before reading original approval storage. It grants
// no approval, mutation, reservation or capability authority.
func (w Work) RequireAdminMFARecoveryIssuePreparationCommand(ctx context.Context, owner FeatureExecutionContributor, issue identity.Command) error {
	_, _, err := w.adminMFARecoveryIssuePreparationScope(ctx, owner, issue)
	return err
}

// RequireAdminMFARecoveryIssuePreparationApproval authenticates the exact
// committed issuance-only capture before capability preparation. The retained
// original signing key, bounded journal reader and original-capture validator
// are the same authorities used by Apply, not another approval mechanism.
//
// The native caller must separately enforce the retained row's original cutoff
// at database time. This read-only gate neither reserves that row nor checks
// present approver/admin authority. Apply must repeat original authentication,
// fence current authority and reserve approval; nil here is not issuance proof.
func (w Work) RequireAdminMFARecoveryIssuePreparationApproval(ctx context.Context, owner FeatureExecutionContributor, issue, capture identity.Command) error {
	coordinator, binding, err := w.adminMFARecoveryIssuePreparationScope(ctx, owner, issue)
	if err != nil {
		return err
	}
	current, currentOK := adminMFARecoveryIssueOriginalIssueCommand(issue)
	original, originalOK := adminMFARecoveryIssueOriginalCaptureCommand(issue, capture)
	if !currentOK || !originalOK || binding != current.Binding {
		return w.fail(ctx, invalidWork())
	}
	observed, err := w.readAdminMFAResetOriginalApproval(ctx, original.Binding)
	if err != nil {
		return err
	}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.result)
		clear(observed.declaration)
	}()
	if observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	key, present := coordinator.keys.retained[uint32(observed.fingerprintKeyVersion)]
	if !present || key == ([32]byte{}) {
		return w.fail(ctx, identity.UnavailableError{})
	}
	//glippy:ignore callee-drops-context -- This closed approval uses the pure feature codec, not the OAuth callback codecs; cancellation is checked below.
	if err := validateAdminMFARecoveryIssueOriginalApproval(issue, capture, observed, key); err != nil {
		return w.fail(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	return nil
}
