package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordChangeInputSelection pins the trusted password consumer
// contract and retention policy rather than accepting them from the command.
type UserAnonymizePasswordChangeInputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizePasswordChangeInputStatus describes one original request-key
// input, never a password consumer acknowledgement.
type UserAnonymizePasswordChangeInputStatus uint8

const (
	// UserAnonymizePasswordChangeInputStaged means this transaction disposed of
	// the input or found the same immutable committed disposition.
	UserAnonymizePasswordChangeInputStaged UserAnonymizePasswordChangeInputStatus = iota + 1
	// UserAnonymizePasswordChangeInputAbsent means no keyed native change for
	// this subject owns the selected request preparation.
	UserAnonymizePasswordChangeInputAbsent
	// UserAnonymizePasswordChangeInputHeld means the current hold prevents disposal.
	UserAnonymizePasswordChangeInputHeld
)

// UserAnonymizePasswordChangeInputResult is provisional until caller commit.
type UserAnonymizePasswordChangeInputResult struct {
	Status UserAnonymizePasswordChangeInputStatus
}

// StageUserAnonymizePasswordChangeInputErasure disposes only the original
// prepared request input for one exact committed keyed password change. It
// retains the original mapping, intent/fingerprint, execution journal, output,
// and replacement. The initiating key cannot execute again after erasure;
// authorized native command recovery remains independent of this input.
// The caller owns a finite primary transaction, keeps the admission locks
// through commit, and rolls back on error. Retry the same scope and original
// command after an uncertain commit. Install the input disposition history first.
func StageUserAnonymizePasswordChangeInputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, commandID identity.CommandID, selection UserAnonymizePasswordChangeInputSelection) (UserAnonymizePasswordChangeInputResult, error) {
	var zero UserAnonymizePasswordChangeInputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_input"}
	if ctx == nil {
		return zero, invalid
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, invalid
	}
	if _, err := identity.ParseCommandID(string(commandID)); err != nil {
		return zero, invalid
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(commandID))
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, UserAnonymizeConsumerSelection{
		ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizePasswordChangeInputResult{Status: UserAnonymizePasswordChangeInputHeld}, nil
	}
	marker, err := base64.RawURLEncoding.DecodeString(string(admission.CommandID))
	if err != nil || len(marker) != 16 {
		return zero, identity.UnavailableError{}
	}
	var committed, prepared, ciphertext bool
	var erased []byte
	err = tx.QueryRow(call, lockUserAnonymizePasswordChangeInputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(&committed, &prepared, &ciphertext, &erased)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizePasswordChangeInputResult{Status: UserAnonymizePasswordChangeInputAbsent}, nil
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if !committed {
		return zero, identity.ConflictError{}
	}
	if !prepared && !ciphertext && len(erased) == 0 {
		return UserAnonymizePasswordChangeInputResult{Status: UserAnonymizePasswordChangeInputAbsent}, nil
	}
	if !prepared || ciphertext == (len(erased) != 0) {
		return zero, identity.ConflictError{}
	}
	staged := UserAnonymizePasswordChangeInputResult{Status: UserAnonymizePasswordChangeInputStaged}
	if len(erased) != 0 {
		if !bytes.Equal(erased, marker) {
			return zero, identity.ConflictError{}
		}
		return staged, nil
	}
	update, err := tx.Exec(call, eraseUserAnonymizePasswordChangeInputSQL, string(scope.TenantID), key, marker)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if update.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return staged, nil
}

const lockUserAnonymizePasswordChangeInputSQL = `SELECT
 COALESCE(c.state='committed' AND c.terminal_class='committed',false),
 m.request_preparation_identity IS NOT NULL,m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by
 FROM identity.request_key_mappings m
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(m.tenant_id,m.route_id,m.command_id)
 JOIN identity_password.replacements r ON (r.tenant_id,r.purpose,r.command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE m.tenant_id=$1 AND m.command_id=$2 AND m.actor_id=$3 AND r.user_id=$3
 AND m.actor_kind='user' AND m.method='POST' AND m.route_id='` + passwordChangeOutputPurpose + `'
 FOR UPDATE OF m FOR SHARE OF c,r`

const eraseUserAnonymizePasswordChangeInputSQL = `UPDATE identity.request_key_mappings
 SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$3
 WHERE tenant_id=$1 AND command_id=$2 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`
