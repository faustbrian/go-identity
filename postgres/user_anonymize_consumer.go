package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeCascadeScope identifies one exact native pending generation. A
// worker must obtain it from trusted dispatch; identifiers are not credentials.
type UserAnonymizeCascadeScope struct {
	TenantID   identity.TenantID
	UserID     identity.UserID
	CascadeID  identity.CascadeID
	Generation uint64
}

// Format keeps pseudonymous subject and cascade identifiers out of diagnostics.
func (UserAnonymizeCascadeScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeCascadeScope(redacted)"))
}

// UserAnonymizeConsumerSelection pins the configured consumer and retention
// revision against the values frozen at admission. Use worker configuration,
// never a selection supplied in an input event or other external request.
type UserAnonymizeConsumerSelection struct {
	ID                     string
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeConsumerAdmission contains the original trigger and the live
// hold locked by the borrowing transaction. Do not retain it after that
// transaction ends or use it as an acknowledgement or deletion grant. The
// worker independently owns the exact retention policy and its local effects.
// CommandID and ManifestVersion identify the already-validated original
// admission for evidence recorded inside that transaction.
type UserAnonymizeConsumerAdmission struct {
	CommandID          identity.CommandID
	ManifestVersion    string
	EventID            string
	EventSchemaVersion uint16
	UserVersion        uint64
	PrivacyEpoch       uint64
	Held               bool
	HoldVersion        uint64
	Deadline           time.Time
}

// Format keeps the original event, subject state and time out of diagnostics.
func (UserAnonymizeConsumerAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeConsumerAdmission(redacted)"))
}

// LockUserAnonymizeConsumerAdmission locks the exact primary user, pending
// cascade and selected consumer in the caller's existing transaction. It
// admits only the original committed command, event and frozen contract. The
// caller supplies a finite context and owns commit/rollback. This function
// does not start a transaction, apply a retention policy, mutate a consumer,
// acknowledge cleanup, or establish that a deadline breach is terminal.
func LockUserAnonymizeConsumerAdmission(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection) (UserAnonymizeConsumerAdmission, error) {
	var zero UserAnonymizeConsumerAdmission
	shape := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, cascadeErr := identity.ParseCascadeID(string(scope.CascadeID))
	if ctx == nil || nilQueryDependency(tx) || shape.Validate(scope.TenantID) != nil || cascadeErr != nil || scope.Generation == 0 ||
		selection.Contract.Version == 0 || selection.Contract.Fingerprint == ([32]byte{}) || selection.RetentionPolicyVersion == 0 ||
		!slices.Contains(identity.UserAnonymizeConsumers(), selection.ID) {
		return zero, identity.InvalidInputError{Field: "user_anonymize_consumer"}
	}
	owner, err := lockPrivacyExportOwner(ctx, tx, PrivacyExportWorkerJobKey{TenantID: scope.TenantID, UserID: scope.UserID})
	if err != nil {
		return zero, err
	}
	cut, err := lockAnonymizedExportCut(ctx, tx, UserAnonymizeExportScope(scope), owner)
	if err != nil {
		return zero, err
	}
	var out UserAnonymizeConsumerAdmission
	var key, fingerprint []byte
	var contractVersion uint32
	err = tx.QueryRow(ctx, lockUserAnonymizeConsumerSQL, string(scope.TenantID), string(scope.CascadeID),
		strconv.FormatUint(scope.Generation, 10), selection.ID, strconv.FormatUint(selection.RetentionPolicyVersion, 10)).Scan(
		&key, &out.EventID, &out.EventSchemaVersion, &out.Deadline, &contractVersion, &fingerprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ConflictError{}
	}
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	if contractVersion != selection.Contract.Version || !bytes.Equal(fingerprint, selection.Contract.Fingerprint[:]) {
		return zero, identity.ConflictError{}
	}
	commandID, commandErr := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(key))
	userVersion, userErr := strconv.ParseUint(owner.version, 10, 64)
	holdVersion, holdErr := strconv.ParseUint(owner.holdVersion, 10, 64)
	if commandErr != nil || userErr != nil || holdErr != nil || userVersion == 0 || holdVersion == 0 ||
		out.EventSchemaVersion != 1 || out.EventID != lifecycleEventID(commandID, 0) || !postgresExactTime(out.Deadline) {
		return zero, identity.UnavailableError{}
	}
	if err := ctx.Err(); err != nil {
		return zero, readFailure(ctx, err)
	}
	out.CommandID, out.ManifestVersion = commandID, userAnonymizeConsumerManifestV1
	out.UserVersion, out.PrivacyEpoch = userVersion, cut
	out.Held, out.HoldVersion, out.Deadline = owner.hold, holdVersion, out.Deadline.UTC()
	return out, nil
}

const userAnonymizeConsumerManifestV1 = "identity-lifecycle-consumers-v1"

// The user and cascade locks were acquired first. Retain the frozen consumer
// row through the owner's effect; the terminal scoped journal is read-only.
const lockUserAnonymizeConsumerSQL = `SELECT c.command_key,c.trigger_event_id,c.trigger_schema_version,c.deadline,
 m.contract_version,m.contract_fingerprint
 FROM identity.user_anonymize_cascades c
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.operation,c.command_key)
 WHERE c.tenant_id=$1 AND c.cascade_id=$2 AND c.generation=$3::text::numeric AND m.consumer_id=$4
 AND c.retention_policy_version=$5::text::numeric AND c.manifest_version='` + userAnonymizeConsumerManifestV1 + `'
 AND c.state='pending' AND j.state='committed' FOR SHARE OF m`
