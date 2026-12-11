package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const passwordChangeOutputPurpose = "identity.password.change"

// UserAnonymizePasswordChangeOutputSelection pins the frozen password consumer
// contract and retention policy from trusted dispatch, not from the command.
type UserAnonymizePasswordChangeOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizePasswordChangeOutputStatus describes one original command's
// generated output, not the closure of the password consumer or the account.
type UserAnonymizePasswordChangeOutputStatus uint8

const (
	// UserAnonymizePasswordChangeOutputStaged means this transaction disposed
	// the output, or already recorded the same committed disposition.
	UserAnonymizePasswordChangeOutputStaged UserAnonymizePasswordChangeOutputStatus = iota + 1
	// UserAnonymizePasswordChangeOutputAbsent means the command is not linked
	// to this account's native password change or never generated output.
	UserAnonymizePasswordChangeOutputAbsent
	// UserAnonymizePasswordChangeOutputHeld means the live hold prevented work.
	UserAnonymizePasswordChangeOutputHeld
)

// UserAnonymizePasswordChangeOutputResult is provisional until the borrowing
// transaction commits. A staged result is not a consumer acknowledgement.
type UserAnonymizePasswordChangeOutputResult struct {
	Status UserAnonymizePasswordChangeOutputStatus
}

// StageUserAnonymizePasswordChangeOutputErasure erases only generated
// ciphertext of one original committed keyed password change. It does not
// discover commands for an account or change the original prepared input,
// receipt, native replacement record, or current credential. The caller owns
// the bounded primary transaction, holds its locks until commit and rolls
// back on error. Retry the exact scope and command after uncertain commit.
// Install UserAnonymizePasswordChangeOutputMigrationSource and upgrade all
// replay readers before enabling disposition.
func StageUserAnonymizePasswordChangeOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, commandID identity.CommandID, selection UserAnonymizePasswordChangeOutputSelection) (UserAnonymizePasswordChangeOutputResult, error) {
	var zero UserAnonymizePasswordChangeOutputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_output"}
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
		return UserAnonymizePasswordChangeOutputResult{Status: UserAnonymizePasswordChangeOutputHeld}, nil
	}

	var originalKey []byte
	var committed, outputPresent, planPresent bool
	var profile *int16
	var started, provenance, erasedCascade, erasedGeneration *string
	err = tx.QueryRow(call, lockUserAnonymizePasswordChangeOutputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(
		&originalKey, &committed, &outputPresent, &planPresent, &profile, &started, &provenance, &erasedCascade, &erasedGeneration,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
			return UserAnonymizePasswordChangeOutputResult{Status: UserAnonymizePasswordChangeOutputAbsent}, nil
		}
		return zero, readFailure(call, err)
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	if !committed || len(originalKey) != 16 {
		return zero, identity.ConflictError{}
	}
	if profile == nil && started == nil && !outputPresent && provenance == nil && erasedCascade == nil && erasedGeneration == nil {
		return UserAnonymizePasswordChangeOutputResult{Status: UserAnonymizePasswordChangeOutputAbsent}, nil
	}
	if !planPresent || profile == nil || !passwordChangePreparedProfile(*profile) || started == nil {
		return zero, identity.ConflictError{}
	}

	generation := strconv.FormatUint(scope.Generation, 10)
	if erasedCascade != nil || erasedGeneration != nil {
		sameMarker := erasedCascade != nil && *erasedCascade == string(scope.CascadeID) && erasedGeneration != nil && *erasedGeneration == generation
		if outputPresent || provenance != nil || !sameMarker {
			return zero, identity.ConflictError{}
		}
		return UserAnonymizePasswordChangeOutputResult{Status: UserAnonymizePasswordChangeOutputStaged}, nil
	}
	if !outputPresent || provenance == nil || *provenance != *started {
		return zero, identity.ConflictError{}
	}
	update, err := tx.Exec(call, eraseUserAnonymizePasswordChangeOutputSQL, string(scope.TenantID), originalKey, string(scope.CascadeID), generation)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if update.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return UserAnonymizePasswordChangeOutputResult{Status: UserAnonymizePasswordChangeOutputStaged}, nil
}

// Password change contributes external admission; protected counters add the
// frozen declaration. These are profiles 2 and 4 in startFeaturePreparation.
func passwordChangePreparedProfile(profile int16) bool { return profile == 2 || profile == 4 }

const lockUserAnonymizePasswordChangeOutputSQL = `SELECT c.command_id,
 COALESCE(c.state='committed' AND c.terminal_class='committed',false), c.preparation_ciphertext IS NOT NULL,
 c.command_plan IS NOT NULL,c.preparation_profile,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.password_change_output_erased_cascade_id,c.password_change_output_erased_generation::text
 FROM identity_password.replacements r
 JOIN identity.commands c USING(tenant_id,purpose,command_id)
 WHERE r.tenant_id=$1 AND r.command_id=$2 AND r.user_id=$3 AND r.purpose='` + passwordChangeOutputPurpose + `'
 FOR UPDATE OF c FOR SHARE OF r`

const eraseUserAnonymizePasswordChangeOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 password_change_output_erased_cascade_id=$3,password_change_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + passwordChangeOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND password_change_output_erased_cascade_id IS NULL`

const readErasedPasswordChangeOutputSQL = `SELECT password_change_output_erased_cascade_id,password_change_output_erased_generation::text
 FROM identity.commands WHERE tenant_id=$1 AND purpose='` + passwordChangeOutputPurpose + `' AND command_id=$2`
