package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const signupOutputConsumer = "identity/password"
const signupOutputPurpose = "identity.password.signup"

// UserAnonymizeSignupOutputSelection pins trusted password consumer and
// retention configuration. Never populate it from a submitted command.
type UserAnonymizeSignupOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeSignupOutputStatus describes only the original signup output,
// not the whole password consumer or the account.
type UserAnonymizeSignupOutputStatus uint8

const (
	// UserAnonymizeSignupOutputStaged means the exact output was disposed in
	// this transaction or the same committed disposition already exists.
	UserAnonymizeSignupOutputStaged UserAnonymizeSignupOutputStatus = iota + 1
	// UserAnonymizeSignupOutputAbsent means the admitted subject has no
	// successful password signup, or its signup did not generate output.
	UserAnonymizeSignupOutputAbsent
	// UserAnonymizeSignupOutputHeld means the current hold prevents disposal.
	UserAnonymizeSignupOutputHeld
)

// UserAnonymizeSignupOutputResult is provisional until the borrowing
// transaction commits. A staged result is not a lifecycle acknowledgement.
type UserAnonymizeSignupOutputResult struct {
	Status UserAnonymizeSignupOutputStatus
}

// StageUserAnonymizeSignupOutputErasure erases only generated ciphertext for
// the admitted subject's original committed identity.password.signup command.
// Other registration origins are outside this operation. It never reads
// verifier bytes or modifies request input, receipt or registration custody.
// Trusted callers supply a finite primary transaction, retain the native
// locks through commit, and roll back on error. Retry the exact scope after
// an uncertain commit. Install UserAnonymizeSignupOutputMigrationSource first.
func StageUserAnonymizeSignupOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeSignupOutputSelection) (UserAnonymizeSignupOutputResult, error) {
	var zero UserAnonymizeSignupOutputResult
	if ctx == nil {
		return zero, identity.InvalidInputError{Field: "user_anonymize_signup_output"}
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, identity.InvalidInputError{Field: "user_anonymize_signup_output"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, UserAnonymizeConsumerSelection{
		ID: signupOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeSignupOutputResult{Status: UserAnonymizeSignupOutputHeld}, nil
	}
	var id []byte
	var committed, output, declared bool
	var profile *int16
	var started, provenance, erasedCascade, erasedGeneration *string
	err = tx.QueryRow(call, lockUserAnonymizeSignupOutputSQL, string(scope.TenantID), string(scope.UserID)).Scan(
		&id, &committed, &output, &declared, &profile, &started, &provenance, &erasedCascade, &erasedGeneration,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
			return UserAnonymizeSignupOutputResult{Status: UserAnonymizeSignupOutputAbsent}, nil
		}
		return zero, readFailure(call, err)
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	if !committed || len(id) != 16 {
		return zero, identity.ConflictError{}
	}
	if profile == nil && started == nil && !output && provenance == nil && erasedCascade == nil && erasedGeneration == nil {
		return UserAnonymizeSignupOutputResult{Status: UserAnonymizeSignupOutputAbsent}, nil
	}
	if !declared || profile == nil || *profile < 1 || *profile > 4 || started == nil {
		return zero, identity.ConflictError{}
	}
	generation := strconv.FormatUint(scope.Generation, 10)
	if erasedCascade != nil || erasedGeneration != nil {
		if output || provenance != nil || erasedCascade == nil || *erasedCascade != string(scope.CascadeID) || erasedGeneration == nil || *erasedGeneration != generation {
			return zero, identity.ConflictError{}
		}
		return UserAnonymizeSignupOutputResult{Status: UserAnonymizeSignupOutputStaged}, nil
	}
	if !output || provenance == nil || *provenance != *started {
		return zero, identity.ConflictError{}
	}
	update, err := tx.Exec(call, eraseUserAnonymizeSignupOutputSQL, string(scope.TenantID), id, string(scope.CascadeID), generation)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if update.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return UserAnonymizeSignupOutputResult{Status: UserAnonymizeSignupOutputStaged}, nil
}

const lockUserAnonymizeSignupOutputSQL = `SELECT c.command_id,
 COALESCE(c.state='committed' AND c.terminal_class='committed',false), c.preparation_ciphertext IS NOT NULL,
 c.command_plan IS NOT NULL,c.preparation_profile,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.signup_output_erased_cascade_id,c.signup_output_erased_generation::text
 FROM identity.registration_bindings b
 JOIN identity.commands c USING(tenant_id,purpose,command_id)
 WHERE b.tenant_id=$1 AND b.user_id=$2 AND b.purpose='` + signupOutputPurpose + `' FOR UPDATE OF c`

const eraseUserAnonymizeSignupOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 signup_output_erased_cascade_id=$3,signup_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + signupOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND signup_output_erased_cascade_id IS NULL`

const readErasedSignupOutputSQL = `SELECT signup_output_erased_cascade_id,signup_output_erased_generation::text
 FROM identity.commands WHERE tenant_id=$1 AND purpose='` + signupOutputPurpose + `' AND command_id=$2`

// Only an explicitly dispositioned, already-terminal signup can recover
// without its generated ciphertext. Legacy intact profiles never call this
// optional-schema query. A missing marker (including a pre-migration schema)
// remains a conflict, not a successful historical classification.
func hasErasedSignupOutput(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, id []byte) (bool, error) {
	var cascade, generation *string
	err := tx.QueryRow(ctx, readErasedSignupOutputSQL, string(tenant), id).Scan(&cascade, &generation)
	if err != nil {
		var pgErr *pgconn.PgError
		if ctx.Err() == nil && (errors.Is(err, pgx.ErrNoRows) || errors.As(err, &pgErr) && pgErr.Code == "42703") {
			return false, nil
		}
		return false, readFailure(ctx, err)
	}
	if cascade == nil || generation == nil {
		return false, nil
	}
	_, scopeErr := identity.ParseCascadeID(*cascade)
	value, genErr := strconv.ParseUint(*generation, 10, 64)
	return scopeErr == nil && genErr == nil && value != 0 && strconv.FormatUint(value, 10) == *generation, nil
}
