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

const passwordResetCompletionOutputPurpose = "identity.password.reset-complete"

// UserAnonymizePasswordResetCompletionOutputSelection pins trusted consumer and
// retention configuration to the values frozen at the original admission.
type UserAnonymizePasswordResetCompletionOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizePasswordResetCompletionOutputStatus describes the generated
// output of one original email-reset command, not password or account closure.
type UserAnonymizePasswordResetCompletionOutputStatus uint8

const (
	// UserAnonymizePasswordResetCompletionOutputStaged means this transaction
	// recorded the disposition, or found the identical committed marker.
	UserAnonymizePasswordResetCompletionOutputStaged UserAnonymizePasswordResetCompletionOutputStatus = iota + 1
	// UserAnonymizePasswordResetCompletionOutputAbsent means the native email
	// reset replacement does not belong to this subject or has no preparation.
	UserAnonymizePasswordResetCompletionOutputAbsent
	// UserAnonymizePasswordResetCompletionOutputHeld means the current hold
	// prevented work before querying any original output.
	UserAnonymizePasswordResetCompletionOutputHeld
)

// UserAnonymizePasswordResetCompletionOutputResult remains provisional until
// the borrowed transaction commits. It is not a consumer acknowledgement.
type UserAnonymizePasswordResetCompletionOutputResult struct {
	Status UserAnonymizePasswordResetCompletionOutputStatus
}

// StageUserAnonymizePasswordResetCompletionOutputErasure erases only generated
// ciphertext of one original committed email password reset. The caller owns a
// finite primary transaction, holds locks through commit, and rolls back on
// error. Retry the identical scope and command after uncertain commit. Install
// UserAnonymizePasswordResetCompletionOutputMigrationSource first. The original
// receipt remains available through separately authorized proof-free recovery;
// initiating retries cannot reconstruct the disposed preparation.
func StageUserAnonymizePasswordResetCompletionOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, commandID identity.CommandID, selection UserAnonymizePasswordResetCompletionOutputSelection) (UserAnonymizePasswordResetCompletionOutputResult, error) {
	var zero UserAnonymizePasswordResetCompletionOutputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_reset_completion_output"}
	if ctx == nil || nilQueryDependency(tx) {
		return zero, invalid
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if _, bounded := ctx.Deadline(); !bounded {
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
	if err := call.Err(); err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizePasswordResetCompletionOutputResult{Status: UserAnonymizePasswordResetCompletionOutputHeld}, nil
	}

	var committed, outputPresent, planPresent bool
	var profile *int16
	var started, provenance, erasedCascade, erasedGeneration *string
	err = tx.QueryRow(call, lockUserAnonymizePasswordResetCompletionOutputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(
		&committed, &outputPresent, &planPresent, &profile, &started, &provenance, &erasedCascade, &erasedGeneration,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
			return UserAnonymizePasswordResetCompletionOutputResult{Status: UserAnonymizePasswordResetCompletionOutputAbsent}, nil
		}
		return zero, readFailure(call, err)
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	if !committed {
		return zero, identity.ConflictError{}
	}
	if profile == nil && started == nil && !outputPresent && provenance == nil && erasedCascade == nil && erasedGeneration == nil {
		return UserAnonymizePasswordResetCompletionOutputResult{Status: UserAnonymizePasswordResetCompletionOutputAbsent}, nil
	}
	// Email reset uses external admission, but its final plan never retains a
	// declaration. Only journal preparation profile 2 can own this output.
	if !planPresent || profile == nil || *profile != 2 || started == nil {
		return zero, identity.ConflictError{}
	}
	generation := strconv.FormatUint(scope.Generation, 10)
	if erasedCascade != nil || erasedGeneration != nil {
		sameMarker := erasedCascade != nil && *erasedCascade == string(scope.CascadeID) && erasedGeneration != nil && *erasedGeneration == generation
		if outputPresent || provenance != nil || !sameMarker {
			return zero, identity.ConflictError{}
		}
		return UserAnonymizePasswordResetCompletionOutputResult{Status: UserAnonymizePasswordResetCompletionOutputStaged}, nil
	}
	if !outputPresent || provenance == nil || *provenance != *started {
		return zero, identity.ConflictError{}
	}
	update, err := tx.Exec(call, eraseUserAnonymizePasswordResetCompletionOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), generation)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if update.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return UserAnonymizePasswordResetCompletionOutputResult{Status: UserAnonymizePasswordResetCompletionOutputStaged}, nil
}

const lockUserAnonymizePasswordResetCompletionOutputSQL = `SELECT
 COALESCE(c.state='committed' AND c.terminal_class='committed',false), c.preparation_ciphertext IS NOT NULL,
 c.command_plan IS NOT NULL,c.preparation_profile,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.password_reset_output_erased_cascade_id,c.password_reset_output_erased_generation::text
 FROM identity_password.replacements r
 JOIN identity.commands c USING(tenant_id,purpose,command_id)
 WHERE r.tenant_id=$1 AND r.command_id=$2 AND r.user_id=$3 AND r.purpose='` + passwordResetCompletionOutputPurpose + `'
 FOR UPDATE OF c FOR SHARE OF r`

const eraseUserAnonymizePasswordResetCompletionOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 password_reset_output_erased_cascade_id=$3,password_reset_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + passwordResetCompletionOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND password_reset_output_erased_cascade_id IS NULL`
