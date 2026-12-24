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

// First password set (OTP or OAuth) reserves its command without feature
// preparation; its only retained payload is the sealed request input on the
// user's own keyed mapping.
const passwordFirstSetPurpose = "identity.password.set"

// UserAnonymizePasswordFirstSetInputStatus describes one original keyed
// first password input, never a Password consumer acknowledgement.
type UserAnonymizePasswordFirstSetInputStatus uint8

const (
	// UserAnonymizePasswordFirstSetInputStaged means this transaction erased
	// the input or found this cascade's own committed disposition.
	UserAnonymizePasswordFirstSetInputStaged UserAnonymizePasswordFirstSetInputStatus = iota + 1
	// UserAnonymizePasswordFirstSetInputAbsent means no keyed first password
	// set of this subject owns a selected request preparation.
	UserAnonymizePasswordFirstSetInputAbsent
	// UserAnonymizePasswordFirstSetInputHeld means the current hold prevents work.
	UserAnonymizePasswordFirstSetInputHeld
)

// UserAnonymizePasswordFirstSetInputResult is provisional until caller commit.
type UserAnonymizePasswordFirstSetInputResult struct {
	Status UserAnonymizePasswordFirstSetInputStatus
}

// StageUserAnonymizePasswordFirstSetInputErasure disposes only the sealed
// request input of one committed first password set keyed under the
// admitted user's own actor. The mapping, intent, journal, output and
// credential stay with their owners; the key cannot execute again. The
// caller owns a finite primary transaction, keeps the admission locks
// through commit and rolls back on error. Install
// UserAnonymizePasswordFirstSetInputMigrationSource first.
func StageUserAnonymizePasswordFirstSetInputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, commandID identity.CommandID, selection UserAnonymizeConsumerSelection) (UserAnonymizePasswordFirstSetInputResult, error) {
	var zero UserAnonymizePasswordFirstSetInputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_first_set_input"}
	if ctx == nil || tx == nil || selection.ID != passwordOutputConsumer {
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
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizePasswordFirstSetInputResult{Status: UserAnonymizePasswordFirstSetInputHeld}, nil
	}
	marker, err := base64.RawURLEncoding.DecodeString(string(admission.CommandID))
	if err != nil || len(marker) != 16 {
		return zero, identity.UnavailableError{}
	}
	var committed, prepared, ciphertext bool
	var erased []byte
	err = tx.QueryRow(call, lockUserAnonymizePasswordFirstSetInputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(&committed, &prepared, &ciphertext, &erased)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizePasswordFirstSetInputResult{Status: UserAnonymizePasswordFirstSetInputAbsent}, nil
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if !committed {
		return zero, identity.ConflictError{}
	}
	if !prepared && !ciphertext && len(erased) == 0 {
		return UserAnonymizePasswordFirstSetInputResult{Status: UserAnonymizePasswordFirstSetInputAbsent}, nil
	}
	if !prepared || ciphertext == (len(erased) != 0) {
		return zero, identity.ConflictError{}
	}
	staged := UserAnonymizePasswordFirstSetInputResult{Status: UserAnonymizePasswordFirstSetInputStaged}
	if len(erased) != 0 {
		if !bytes.Equal(erased, marker) {
			return zero, identity.ConflictError{}
		}
		return staged, nil
	}
	update, err := tx.Exec(call, eraseUserAnonymizePasswordFirstSetInputSQL, string(scope.TenantID), key, marker)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if update.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return staged, nil
}

const lockUserAnonymizePasswordFirstSetInputSQL = `SELECT
 COALESCE(c.state='committed' AND c.terminal_class='committed',false),
 m.request_preparation_identity IS NOT NULL,m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by
 FROM identity.request_key_mappings m
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(m.tenant_id,m.route_id,m.command_id)
 WHERE m.tenant_id=$1 AND m.command_id=$2 AND m.actor_id=$3
 AND m.actor_kind='user' AND m.method='POST' AND m.route_id='` + passwordFirstSetPurpose + `'
 FOR UPDATE OF m FOR SHARE OF c`

const eraseUserAnonymizePasswordFirstSetInputSQL = `UPDATE identity.request_key_mappings
 SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$3
 WHERE tenant_id=$1 AND command_id=$2 AND route_id='` + passwordFirstSetPurpose + `'
 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`
