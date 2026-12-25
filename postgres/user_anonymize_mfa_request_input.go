package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeMFARequestInputRoutes are the keyed MFA routes whose sealed
// request input identity/mfa owns on the user's own mapping.
func UserAnonymizeMFARequestInputRoutes() []string {
	return slices.Clone(userAnonymizeMFARequestInputRoutes)
}

var userAnonymizeMFARequestInputRoutes = []string{
	"identity.mfa.enable", "identity.mfa.factor-update", "identity.mfa.disable", "identity.mfa.totp-uri",
	"identity.mfa.otp-send", "identity.mfa.otp-verify", "identity.mfa.security-key-register-options",
}

const userAnonymizeMFARequestInputRoutesSQL = `'identity.mfa.enable','identity.mfa.factor-update','identity.mfa.disable','identity.mfa.totp-uri',` +
	`'identity.mfa.otp-send','identity.mfa.otp-verify','identity.mfa.security-key-register-options'`

// UserAnonymizeMFARequestInputStatus describes one keyed MFA request input,
// never an identity/mfa acknowledgement.
type UserAnonymizeMFARequestInputStatus uint8

const (
	// UserAnonymizeMFARequestInputStaged means this transaction erased the
	// input or found this cascade's own disposition.
	UserAnonymizeMFARequestInputStaged UserAnonymizeMFARequestInputStatus = iota + 1
	// UserAnonymizeMFARequestInputAbsent means the subject owns no sealed
	// input under this keyed command.
	UserAnonymizeMFARequestInputAbsent
	// UserAnonymizeMFARequestInputHeld means the current hold prevents work.
	UserAnonymizeMFARequestInputHeld
)

// UserAnonymizeMFARequestInputResult is provisional until caller commit.
type UserAnonymizeMFARequestInputResult struct {
	Status UserAnonymizeMFARequestInputStatus
}

// StageUserAnonymizeMFARequestInputErasure disposes only the sealed request
// input of one terminal keyed MFA command under the admitted user's own actor.
// The mapping, command, journal and output stay with their owners; the key
// cannot execute again. A command that is still pending keeps its input, so
// its retry can finish. The caller owns a finite primary transaction, keeps
// the admission locks through commit and rolls back on error. Install
// UserAnonymizeMFARequestInputMigrationSource first.
func StageUserAnonymizeMFARequestInputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, route string, commandID identity.CommandID, selection UserAnonymizeConsumerSelection) (UserAnonymizeMFARequestInputResult, error) {
	var zero UserAnonymizeMFARequestInputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_mfa_request_input"}
	if ctx == nil || tx == nil || selection.ID != anonymizeFactorOwner || !slices.Contains(userAnonymizeMFARequestInputRoutes, route) {
		return zero, invalid
	}
	if err := identity.CallerCause(ctx); err != nil {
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
		return UserAnonymizeMFARequestInputResult{Status: UserAnonymizeMFARequestInputHeld}, nil
	}
	marker, err := base64.RawURLEncoding.DecodeString(string(admission.CommandID))
	if err != nil || len(marker) != 16 {
		return zero, identity.UnavailableError{}
	}
	var terminal, prepared, ciphertext bool
	var erased []byte
	err = tx.QueryRow(call, lockUserAnonymizeMFARequestInputSQL, string(scope.TenantID), key, string(scope.UserID), route).Scan(&terminal, &prepared, &ciphertext, &erased)
	if errors.Is(err, pgx.ErrNoRows) && identity.CallerCause(call) == nil {
		return UserAnonymizeMFARequestInputResult{Status: UserAnonymizeMFARequestInputAbsent}, nil
	}
	if err != nil || identity.CallerCause(call) != nil {
		return zero, readFailure(call, err)
	}
	if !prepared && !ciphertext && len(erased) == 0 {
		return UserAnonymizeMFARequestInputResult{Status: UserAnonymizeMFARequestInputAbsent}, nil
	}
	if !terminal || !prepared || ciphertext == (len(erased) != 0) {
		return zero, identity.ConflictError{}
	}
	staged := UserAnonymizeMFARequestInputResult{Status: UserAnonymizeMFARequestInputStaged}
	if len(erased) != 0 {
		if !bytes.Equal(erased, marker) {
			return zero, identity.ConflictError{}
		}
		return staged, nil
	}
	update, err := tx.Exec(call, eraseUserAnonymizeMFARequestInputSQL, string(scope.TenantID), key, marker, route)
	if err != nil || identity.CallerCause(call) != nil {
		return zero, readFailure(call, err)
	}
	if update.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return staged, nil
}

const lockUserAnonymizeMFARequestInputSQL = `SELECT COALESCE(c.state IN ('committed','aborted'),false),
 m.request_preparation_identity IS NOT NULL,m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by
 FROM identity.request_key_mappings m
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(m.tenant_id,m.route_id,m.command_id)
 WHERE m.tenant_id=$1 AND m.command_id=$2 AND m.actor_id=$3 AND m.route_id=$4
 AND m.actor_kind='user' AND m.method='POST'
 FOR UPDATE OF m FOR SHARE OF c`

const eraseUserAnonymizeMFARequestInputSQL = `UPDATE identity.request_key_mappings
 SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$3
 WHERE tenant_id=$1 AND command_id=$2 AND route_id=$4
 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`
