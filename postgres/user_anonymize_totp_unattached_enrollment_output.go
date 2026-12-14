package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeTOTPUnattachedEnrollmentOutputStatus describes only generated
// output of one authenticated, audited unattached TOTP noncommit, not full MFA.
type UserAnonymizeTOTPUnattachedEnrollmentOutputStatus uint8

const (
	// UserAnonymizeTOTPUnattachedEnrollmentOutputStaged is provisional until the
	// caller commits, or observes the same immutable committed disposition.
	UserAnonymizeTOTPUnattachedEnrollmentOutputStaged UserAnonymizeTOTPUnattachedEnrollmentOutputStatus = iota + 1
	// UserAnonymizeTOTPUnattachedEnrollmentOutputHeld leaves custody untouched.
	UserAnonymizeTOTPUnattachedEnrollmentOutputHeld
)

// StageUserAnonymizeTOTPUnattachedEnrollmentOutputErasure clears only the
// unopened generated output pair after the exact native TOTP original settled
// as audited aborted/dependency-failure without final attachment. The registered
// native owner authenticates method, subject and full original session/binding
// from sealed input without a bearer, restore or executable command. Pending,
// attached, factored, unmarked absent or mismatched histories fail closed.
//
// Install and validate UserAnonymizeTOTPUnattachedEnrollmentOutputMigrationSource
// and upgrade recovery readers before use. Call first in a finite borrowed
// primary transaction with no previous lookup locks, and use it serially.
// Claim precedes exact current MFA admission, journal and mapping locks; a hold
// precedes optional schema or input inspection. Commit only Staged; roll back
// every error. Retry uncertainty with identical scope, original and owner.
//
// No generated ciphertext is selected. Original input, declaration, start
// provenance, journal fence, failure audit and receipt remain unchanged. The
// same original remains credential-free readable after erasure; no execution,
// enrollment generation, factor change or MFA acknowledgement is granted.
func (c *Coordinator) StageUserAnonymizeTOTPUnattachedEnrollmentOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizeTOTPEnrollmentOutputSelection, owner RequestKeyPreparationContributor) (UserAnonymizeTOTPUnattachedEnrollmentOutputStatus, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_totp_unattached_enrollment_output"}
	if ctx == nil || nilQueryDependency(tx) || c == nil {
		return 0, invalid
	}
	if err := ctx.Err(); err != nil {
		return 0, readFailure(ctx, err)
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return 0, invalid
	}
	matcher, native := owner.(totpEnrollmentCustodyMatcher)
	if _, err := identity.ParseCommandID(string(original)); err != nil || c.requestKeys == nil ||
		!validRequestKeyConfig(*c.requestKeys) || !native || nilQueryDependency(matcher) {
		return 0, invalid
	}
	feature := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: totpEnrollmentOutputOperation()}
	request := RequestKeyScope{TenantID: scope.TenantID, ActorID: identity.ActorID(scope.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: totpEnrollmentOutputPurpose}
	if c.validateRequestPreparation(request, feature, owner) != nil {
		return 0, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nested, err := tx.Begin(call)
	if err != nil || nilQueryDependency(nested) {
		return 0, readFailure(call, err)
	}
	closed := false
	defer func() {
		if !closed {
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer stop()
			_ = nested.Rollback(cleanup)
		}
	}()
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	pinned := UserAnonymizeConsumerSelection{ID: anonymizeFactorOwner, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion}
	proof := userAnonymizeTOTPUnattachedEnrollmentRecovery{coordinator: c, scope: scope, selection: pinned, original: original, owner: owner, matcher: matcher}
	claim, err := proof.claim(call, nested, key)
	if err != nil {
		return 0, err
	}
	binding, err := c.totpUnattachedEnrollmentBinding(scope, original, claim)
	if err != nil {
		return 0, err
	}
	admission, err := LockUserAnonymizeConsumerAdmission(call, nested, scope, pinned)
	if err != nil {
		return 0, err
	}
	if admission.Held {
		if err := nested.Rollback(call); err != nil {
			return 0, readFailure(call, err)
		}
		closed = true
		return UserAnonymizeTOTPUnattachedEnrollmentOutputHeld, nil
	}
	if err := requireTOTPUnattachedEnrollmentOutputStorage(call, nested); err != nil {
		return 0, err
	}
	var output, eligible bool
	var erasedCascade, erasedGeneration *string
	err = nested.QueryRow(call, lockTOTPUnattachedEnrollmentOutputSQL, key, string(scope.TenantID)).Scan(&output, &eligible, &erasedCascade, &erasedGeneration)
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	if !eligible {
		return 0, identity.ConflictError{}
	}
	observed, err := proof.observe(call, nested, key)
	if err != nil {
		return 0, err
	}
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID,
		ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID,
		AnonymousFlowID: binding.AnonymousFlowID, LinkMode: binding.LinkMode}
	receipt, receiptErr := commandReceipt(query, observed, nil)
	if receipt.Outcome != identity.CommitOutcomeNotCommitted || !errors.As(receiptErr, new(identity.UnavailableError)) {
		return 0, identity.ConflictError{}
	}
	marker := strconv.FormatUint(scope.Generation, 10)
	if erasedCascade != nil || erasedGeneration != nil {
		if output || erasedCascade == nil || *erasedCascade != string(scope.CascadeID) || erasedGeneration == nil || *erasedGeneration != marker {
			return 0, identity.ConflictError{}
		}
	} else {
		if !output {
			return 0, identity.ConflictError{}
		}
		tag, err := nested.Exec(call, eraseTOTPUnattachedEnrollmentOutputSQL, key, string(scope.TenantID), string(scope.CascadeID), marker)
		if err != nil || call.Err() != nil {
			return 0, readFailure(call, err)
		}
		if tag.RowsAffected() != 1 {
			return 0, identity.ConflictError{}
		}
	}
	if err := nested.Commit(call); err != nil {
		return 0, readFailure(call, err)
	}
	closed = true
	return UserAnonymizeTOTPUnattachedEnrollmentOutputStaged, nil
}

// Called only for an absent-output terminal original. Optional JSON lookup keeps
// pre-migration readers working; missing/unvalidated or foreign markers never
// turn pending or unmarked absence into a historical noncommit.
func requireMatchingTOTPUnattachedEnrollmentOutputDisposition(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, key []byte) error {
	if err := requireTOTPUnattachedEnrollmentOutputStorage(ctx, tx); err != nil {
		return err
	}
	var cascade, generation *string
	if err := tx.QueryRow(ctx, readTOTPUnattachedEnrollmentOutputDispositionSQL, key, string(scope.TenantID)).Scan(&cascade, &generation); err != nil || ctx.Err() != nil {
		return readFailure(ctx, err)
	}
	if cascade == nil || *cascade != string(scope.CascadeID) || generation == nil || *generation != strconv.FormatUint(scope.Generation, 10) {
		return identity.UnavailableError{}
	}
	return nil
}

const lockTOTPUnattachedEnrollmentOutputSQL = `SELECT j.preparation_ciphertext IS NOT NULL,
 j.state='aborted' AND j.terminal_class='dependency-failure' AND j.result_version=1 AND j.result IS NOT NULL
 AND j.terminal_at IS NOT NULL AND j.command_plan IS NULL AND j.preparation_profile=4,
 j.totp_unattached_enrollment_output_erased_cascade_id,j.totp_unattached_enrollment_output_erased_generation::text
 FROM identity.commands j WHERE j.command_id=$1 AND j.tenant_id=$2 AND j.purpose='` + totpEnrollmentOutputPurpose + `' FOR UPDATE OF j`

const eraseTOTPUnattachedEnrollmentOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 totp_unattached_enrollment_output_erased_cascade_id=$3,totp_unattached_enrollment_output_erased_generation=$4::text::numeric
 WHERE command_id=$1 AND tenant_id=$2 AND purpose='` + totpEnrollmentOutputPurpose + `'
 AND state='aborted' AND terminal_class='dependency-failure' AND command_plan IS NULL AND preparation_profile=4
 AND preparation_ciphertext IS NOT NULL AND totp_unattached_enrollment_output_erased_cascade_id IS NULL`

const readTOTPUnattachedEnrollmentOutputDispositionSQL = `SELECT to_jsonb(j)->>'totp_unattached_enrollment_output_erased_cascade_id',
 to_jsonb(j)->>'totp_unattached_enrollment_output_erased_generation'
 FROM identity.commands j WHERE j.command_id=$1 AND j.tenant_id=$2 AND j.purpose='` + totpEnrollmentOutputPurpose + `'
 AND j.state='aborted' AND j.terminal_class='dependency-failure' AND j.command_plan IS NULL AND j.preparation_profile=4`
