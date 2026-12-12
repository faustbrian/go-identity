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

// UserAnonymizeSigninRecordDisposition is the provisional outcome for one
// exact original sign-in. Zero reports no observation.
type UserAnonymizeSigninRecordDisposition uint8

const (
	// UserAnonymizeSigninRecordStaged means the same generation's erasure
	// is visible in the borrowed transaction, including an exact retry.
	UserAnonymizeSigninRecordStaged UserAnonymizeSigninRecordDisposition = iota + 1
	// UserAnonymizeSigninRecordHeld means the live hold prevented any read
	// of the original record or its disposition.
	UserAnonymizeSigninRecordHeld
)

// StageUserAnonymizeSigninRecordErasure removes only the signed payload for
// an exact committed native password, username or phone-password sign-in.
// A trusted retention worker supplies the original command and obtains the
// scope and selection from the admitted cascade and its own configuration.
// Hold, scope, contract and retention checks run in the borrowed primary
// transaction before the payload row is read. Missing or mismatching original
// custody is a conflict, not evidence that the subject has no records.
//
// The caller owns commit and rollback and must preserve the admission locks
// until it finishes. The method does not read the signed payload, change its
// original command or session, acknowledge the password consumer, or authorize
// an account-wide sweep. Install the complete optional migration before using
// this writer. Treat every error as requiring rollback of the borrowed work.
func (r *Repository) StageUserAnonymizeSigninRecordErasure(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, original identity.CommandID) (UserAnonymizeSigninRecordDisposition, error) {
	if ctx == nil || !r.configuredWriter() {
		return 0, password.ErrPasswordWork
	}
	if _, finite := ctx.Deadline(); !finite {
		return 0, password.ErrPasswordWork
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		return 0, identity.InvalidInputError{Field: "signin_command_id"}
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil || len(command) != 16 {
		return 0, identity.InvalidInputError{Field: "signin_command_id"}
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
		return UserAnonymizeSigninRecordHeld, nil
	}

	var purpose string
	var disposed bool
	var cascade, generation, retention *string
	var revision *uint32
	var fingerprint []byte
	err = tx.QueryRow(bounded, lockUserAnonymizeSigninRecordSQL, string(original), string(scope.TenantID), string(scope.UserID), command).Scan(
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
		return UserAnonymizeSigninRecordStaged, nil
	}
	if cascade != nil || generation != nil || revision != nil || fingerprint != nil || retention != nil {
		return 0, password.ErrPasswordWork
	}
	tag, err := tx.Exec(bounded, eraseUserAnonymizeSigninRecordSQL, string(original), string(scope.TenantID), string(scope.UserID), command, purpose,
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
	return UserAnonymizeSigninRecordStaged, nil
}

// Sign-in uses its original command ID as proof ID. The exact immutable keys
// and already committed original journal prevent an unfinished comparison from
// becoming a retained outcome or losing evidence needed by reconciliation.
const lockUserAnonymizeSigninRecordSQL = `SELECT p.purpose,p.record IS NULL,p.erased_cascade_id,p.erased_generation::text,
 p.erased_contract_version,p.erased_contract_fingerprint,p.erased_retention_policy_version::text
 FROM identity_password.signin_records p
 JOIN identity.commands c USING(tenant_id,purpose,command_id)
 WHERE p.proof_id=$1 AND p.tenant_id=$2 AND p.user_id=$3 AND p.command_id=$4
 AND p.purpose IN('identity.password.signin','identity.username.signin','identity.phone.password-signin')
 AND c.state='committed' FOR UPDATE OF p`

const eraseUserAnonymizeSigninRecordSQL = `UPDATE identity_password.signin_records
 SET record=NULL,erased_cascade_id=$6,erased_generation=$7::text::numeric,
 erased_contract_version=$8,erased_contract_fingerprint=$9,erased_retention_policy_version=$10::text::numeric
 WHERE proof_id=$1 AND tenant_id=$2 AND user_id=$3 AND command_id=$4 AND purpose=$5
 AND record IS NOT NULL AND erased_cascade_id IS NULL`
