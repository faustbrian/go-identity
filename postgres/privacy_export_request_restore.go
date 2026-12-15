package postgres

import (
	"context"
	"encoding/base64"
	"errors"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// RestorePrivacyExportRequest restores committed original intent from the sole
// command journal after current native authentication and policy admission.
// The supplied native session binding is only a candidate: the retained full
// intent digest and authenticated snapshot must match it exactly. No freshly
// read identity/privacy version can replace the original receipt's values.
// Authorized absence is found=false; partial/retired/unknown history fails
// closed and must not cause another password proof or replacement command.
// Restored intent is not result disclosure: use PrivacyExportService.Recover.
func (o *PrivacyExportUnitOfWork) RestorePrivacyExportRequest(ctx context.Context, binding identity.CommandBinding, sessionID string, sessionVersion uint64) (identity.PrivacyExportRequestCommand, bool, error) {
	zero := identity.PrivacyExportRequestCommand{}
	if o == nil || o.coordinator == nil || o.coordinator.pool == nil || o.coordinator.pool.Raw() == nil || ctx == nil || !validNativePrivacyCapabilityBinding(binding) || !queryScopeText(sessionID) || sessionVersion == 0 {
		return zero, false, invalidPlan()
	}
	c := o.coordinator
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	tx, err := c.pool.Raw().BeginTx(bounded, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, false, identity.UnavailableError{}
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), c.maximumDuration)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	id, _ := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	observed, readErr := readRecoveryObservation(bounded, tx, id)
	if errors.Is(readErr, pgx.ErrNoRows) {
		return zero, false, nil
	}
	result, err := commandReceipt(creationRecoveryQuery(binding), observed, readErr)
	if err != nil || result.Binding != binding || result.Outcome != identity.CommitOutcomeCommitted || result.PrivacyExport == nil {
		return zero, true, identity.UnknownCommitError{CommandID: binding.CommandID}
	}
	intent, err := restorePrivacyExportRequestIntent(result, sessionID, sessionVersion, o.keys)
	if err != nil {
		return zero, true, err
	}
	if _, err := o.observePrivacyExportInTx(bounded, tx, intent, result); err != nil {
		return zero, true, err
	}
	return intent, true, nil
}

func restorePrivacyExportRequestIntent(result identity.CommandResult, sessionID string, sessionVersion uint64, keys []identity.PrivacyExportEvidenceKey) (identity.PrivacyExportRequestCommand, error) {
	zero := identity.PrivacyExportRequestCommand{}
	if result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.PrivacyExport == nil {
		return zero, identity.UnavailableError{}
	}
	receipt := result.PrivacyExport
	intent := identity.PrivacyExportRequestCommand{Binding: result.Binding,
		ExpectedIdentityVersion: receipt.Snapshot.IdentityVersion, ExpectedAuthorityVersion: receipt.ExpectedAuthorityVersion,
		ExpectedPrivacyEpoch: receipt.ExpectedPrivacyEpoch, SessionID: sessionID, SessionVersion: sessionVersion,
		MaximumBytes: receipt.MaximumBytes, ArtifactTTL: receipt.ArtifactTTL}
	for _, contributor := range receipt.Snapshot.Contributors {
		intent.Projections = append(intent.Projections, identity.PrivacyExportProjectionSpecV1{ContributorID: contributor.ContributorID, ProjectionID: contributor.ProjectionID})
	}
	for _, key := range keys {
		if snapshot, err := result.ValidatePrivacyExportRequest(intent, key); err == nil && snapshot.Valid() {
			return intent, nil
		}
	}
	return zero, identity.ForbiddenError{}
}
