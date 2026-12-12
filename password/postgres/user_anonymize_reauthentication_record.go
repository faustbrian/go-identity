package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeReauthenticationRecordDisposition is the provisional outcome for one
// exact original password verification. Zero reports no observation.
type UserAnonymizeReauthenticationRecordDisposition uint8

const (
	// UserAnonymizeReauthenticationRecordStaged means the same generation's erasure
	// is visible in the borrowed transaction, including an exact retry.
	UserAnonymizeReauthenticationRecordStaged UserAnonymizeReauthenticationRecordDisposition = iota + 1
	// UserAnonymizeReauthenticationRecordHeld means the live hold prevented any read
	// of the original record or its disposition.
	UserAnonymizeReauthenticationRecordHeld
)

// StageUserAnonymizeReauthenticationRecordErasure removes only the signed
// payload of one exact committed native password verification. Trusted retention
// work supplies the original command and admitted frozen consumer selection.
// The existing kernel admission checks the generation, pending subject, selected
// contract, retention and current hold before the original row is inspected.
//
// Install all UserAnonymizeReauthenticationRecordMigrationSource phases before
// enabling this writer. The caller owns commit/rollback and must preserve the
// admission locks through completion; every error requires rollback. No payload
// is transferred, original command is changed, consumption tuple is cleared,
// session is created, proof is signed or consumer acknowledgement is staged.
// An exact retry verifies the same immutable marker rather than rewriting it.
func (r *Repository) StageUserAnonymizeReauthenticationRecordErasure(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, original identity.CommandID) (UserAnonymizeReauthenticationRecordDisposition, error) {
	if ctx == nil || !r.configuredWriter() {
		return 0, password.ErrPasswordWork
	}
	if _, finite := ctx.Deadline(); !finite {
		return 0, password.ErrPasswordWork
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		return 0, identity.InvalidInputError{Field: "reauthentication_command_id"}
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil || len(command) != 16 {
		return 0, identity.InvalidInputError{Field: "reauthentication_command_id"}
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return 0, err
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(bounded, tx, scope, kernel.UserAnonymizeConsumerSelection{
		ID: "identity/password", Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return 0, err
	}
	if err := bounded.Err(); err != nil {
		return 0, err
	}
	if admission.Held {
		return UserAnonymizeReauthenticationRecordHeld, nil
	}

	var purpose string
	var disposed bool
	var cascade, generation, retention *string
	var revision *uint32
	var fingerprint []byte
	err = tx.QueryRow(bounded, lockUserAnonymizeReauthenticationRecordSQL, string(original), string(scope.TenantID), string(scope.UserID), command).Scan(
		&purpose, &disposed, &cascade, &generation, &revision, &fingerprint, &retention,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		if err := bounded.Err(); err != nil {
			return 0, err
		}
		return 0, identity.ConflictError{}
	}
	if err != nil {
		return 0, readerFailure(bounded)
	}
	if err := bounded.Err(); err != nil {
		return 0, err
	}
	generationValue := strconv.FormatUint(scope.Generation, 10)
	retentionValue := strconv.FormatUint(selection.RetentionPolicyVersion, 10)
	if disposed {
		if cascade == nil || *cascade != string(scope.CascadeID) || generation == nil || *generation != generationValue ||
			revision == nil || *revision != selection.Contract.Version || !bytes.Equal(fingerprint, selection.Contract.Fingerprint[:]) ||
			retention == nil || *retention != retentionValue {
			return 0, identity.ConflictError{}
		}
		return UserAnonymizeReauthenticationRecordStaged, nil
	}
	if cascade != nil || generation != nil || revision != nil || fingerprint != nil || retention != nil {
		return 0, password.ErrPasswordWork
	}
	tag, err := tx.Exec(bounded, eraseUserAnonymizeReauthenticationRecordSQL, string(original), string(scope.TenantID), string(scope.UserID), command, purpose,
		string(scope.CascadeID), generationValue, selection.Contract.Version, selection.Contract.Fingerprint[:], retentionValue)
	if err != nil {
		return 0, readerFailure(bounded)
	}
	if tag.RowsAffected() != 1 {
		return 0, identity.ConflictError{}
	}
	if err := bounded.Err(); err != nil {
		return 0, err
	}
	return UserAnonymizeReauthenticationRecordStaged, nil
}

// Password verification uses its original command ID as proof ID. The exact immutable keys
// and already committed original journal prevent an unfinished comparison from
// becoming a retained outcome or losing evidence needed by reconciliation.
const lockUserAnonymizeReauthenticationRecordSQL = `SELECT p.purpose,p.record IS NULL,p.erased_cascade_id,p.erased_generation::text,
 p.erased_contract_version,p.erased_contract_fingerprint,p.erased_retention_policy_version::text
 FROM identity_password.reauthentication_records p
 JOIN identity.commands c USING(tenant_id,purpose,command_id)
 WHERE p.proof_id=$1 AND p.tenant_id=$2 AND p.user_id=$3 AND p.command_id=$4
 AND p.purpose='identity.password.verify'
 AND c.state='committed' FOR UPDATE OF p`

const eraseUserAnonymizeReauthenticationRecordSQL = `UPDATE identity_password.reauthentication_records
 SET record=NULL,erased_cascade_id=$6,erased_generation=$7::text::numeric,
 erased_contract_version=$8,erased_contract_fingerprint=$9,erased_retention_policy_version=$10::text::numeric
 WHERE proof_id=$1 AND tenant_id=$2 AND user_id=$3 AND command_id=$4 AND purpose=$5
 AND record IS NOT NULL AND erased_cascade_id IS NULL`

// RecoveryWork already owns the exact original native command and disclosure
// policy. This is historical custody only, never replacement authentication or
// an authority to settle a pending original whose payload has disappeared.
func recoverDisposedReauthenticationRecord(ctx context.Context, w kernel.RecoveryWork, binding identity.CommandBinding, command []byte) (kernel.RecoveryStatus, error) {
	rows, err := w.Query(ctx, readDisposedReauthenticationRecordSQL,
		string(binding.CommandID), string(binding.TenantID), string(binding.UserID), command, binding.OperationID)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	var present bool
	if !rows.Next() || rows.Scan(&present) != nil || rows.Next() || rows.Err() != nil || !present {
		return kernel.RecoveryUnknown, password.ErrPasswordWork
	}
	return kernel.RecoveryCommitted, nil
}

// The exact original journal must already be committed. The disposed marker
// must still belong to its frozen cascade and selected password consumer. No
// current hold, session, user status or cascade-completion fact grants new proof
// eligibility or changes the historical result.
const readDisposedReauthenticationRecordSQL = `SELECT EXISTS (
 SELECT 1 FROM identity_password.reauthentication_records p
 JOIN identity.commands original USING(tenant_id,purpose,command_id)
 JOIN identity.user_anonymize_cascades g ON (g.tenant_id,g.cascade_id,g.generation,g.user_id,g.retention_policy_version)
  =(p.tenant_id,p.erased_cascade_id,p.erased_generation,p.user_id,p.erased_retention_policy_version)
 JOIN identity.user_anonymize_consumers c ON (c.tenant_id,c.cascade_id,c.generation)
  =(g.tenant_id,g.cascade_id,g.generation)
 WHERE p.proof_id=$1 AND p.tenant_id=$2 AND p.user_id=$3 AND p.command_id=$4 AND p.purpose=$5
 AND p.record IS NULL AND original.state='committed' AND c.consumer_id='identity/password'
 AND c.contract_version=p.erased_contract_version AND c.contract_fingerprint=p.erased_contract_fingerprint)`
