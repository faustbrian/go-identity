package postgres

import (
	"context"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const currentPrivacyArchiveHoldReleaseSQL = `SELECT legal_hold_version::text FROM identity.users
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold_version=$3::numeric AND NOT legal_hold`

// ConfirmPrivacyArchiveHoldRelease verifies an already acquired release
// receipt against the original durable command, then checks that its exact
// version is still unheld on the primary. A reconstructed or stale receipt
// cannot select an unrelated release, and a bare current-state read cannot
// substitute for the original transition.
//
// This trusted owner check does not authenticate a caller, extend authority,
// retain locks, or contact storage. The caller must enforce current
// authorization and the corresponding exact storage-side predecessor/version
// fence so a concurrent newer placement cannot be undone after this read.
func (c *Coordinator) ConfirmPrivacyArchiveHoldRelease(ctx context.Context, expected identity.CommandResult) error {
	if c == nil || c.pool == nil || c.pool.Raw() == nil || c.maximumDuration <= 0 || ctx == nil {
		return coordinatorError()
	}
	op := PrivacyArchiveHoldReleaseRegistration().Operation
	b := expected.Binding
	if expected.Outcome != identity.CommitOutcomeCommitted || expected.Feature == nil || expected.Feature.Operation != op ||
		expected.AuditEventID == "" || expected.Validate() != nil || !validPrivacyArchiveHoldBinding(b, op) {
		return identity.InvalidInputError{Field: "privacy_archive_hold_release"}
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	q := identity.RecoveryQuery{
		CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind,
		OperationID: b.OperationID, RecordID: b.RecordID,
	}
	observed, err := c.readCommand(bounded, b.CommandID)
	current, err := commandReceipt(q, observed, err)
	if err != nil {
		return err
	}
	if current.Outcome != identity.CommitOutcomeCommitted || current.Binding != b || current.Feature == nil ||
		*current.Feature != *expected.Feature || current.AuditEventID != expected.AuditEventID {
		return identity.ConflictError{}
	}
	version := strconv.FormatUint(current.Feature.AfterVersion, 10)
	var confirmed string
	err = c.pool.Raw().QueryRow(bounded, currentPrivacyArchiveHoldReleaseSQL, string(b.TenantID), string(b.UserID), version).Scan(&confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.ConflictError{}
	}
	if err != nil || bounded.Err() != nil {
		return readFailure(bounded, err)
	}
	if confirmed != version {
		return identity.UnavailableError{}
	}
	return nil
}
