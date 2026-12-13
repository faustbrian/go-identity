package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const mfaOTPInputPurpose = "identity.mfa.otp-verify"

// UserAnonymizeMFAOTPInputSelection pins the trusted MFA consumer and retention
// revision frozen by the original anonymization admission.
type UserAnonymizeMFAOTPInputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeMFAOTPInputStatus describes only one original completion input,
// not MFA cleanup, factor revocation, consumer progress or acknowledgement.
type UserAnonymizeMFAOTPInputStatus uint8

const (
	// UserAnonymizeMFAOTPInputStaged means this transaction replaced the input
	// wrapper or found the same immutable committed disposition.
	UserAnonymizeMFAOTPInputStaged UserAnonymizeMFAOTPInputStatus = iota + 1
	// UserAnonymizeMFAOTPInputAbsent means no exact original OTP completion exists.
	UserAnonymizeMFAOTPInputAbsent
	// UserAnonymizeMFAOTPInputHeld means the current hold prevented inspection.
	UserAnonymizeMFAOTPInputHeld
)

// UserAnonymizeMFAOTPInputResult is provisional until caller commit. It never
// contains encrypted attempt custody, generated output, a binding or a plan.
type UserAnonymizeMFAOTPInputResult struct {
	Status UserAnonymizeMFAOTPInputStatus
}

// StageUserAnonymizeMFAOTPInputErasure replaces only the wrapped declaration
// of one original committed profile-4 native OTP completion with its unchanged
// final command plan. That terminal plan independently supports replay/recovery;
// pending preparation still requires the wrapper and is never eligible here.
// The original claim, binding, journal, receipt and generated output remain.
//
// Install and validate UserAnonymizeMFAOTPInputMigrationSource before enabling
// this opt-in stage. The caller owns a bounded primary transaction, retains
// admission locks through commit, and must roll back on error. Retry uncertain
// commit with the same scope and original command. No credential is decrypted,
// returned, regenerated or delivered. Missing native lineage fails closed.
func StageUserAnonymizeMFAOTPInputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizeMFAOTPInputSelection) (UserAnonymizeMFAOTPInputResult, error) {
	var zero UserAnonymizeMFAOTPInputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_mfa_otp_input"}
	if ctx == nil {
		return zero, invalid
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, invalid
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		return zero, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, UserAnonymizeConsumerSelection{
		ID: anonymizeFactorOwner, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeMFAOTPInputResult{Status: UserAnonymizeMFAOTPInputHeld}, nil
	}
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	observed := commandObservation{tenant: string(scope.TenantID), purpose: mfaOTPInputPurpose}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.declaration)
		clear(observed.result)
	}()
	var started, generation, erasedCascade, erasedGeneration *string
	err = tx.QueryRow(call, lockUserAnonymizeMFAOTPInputSQL, string(scope.TenantID), key).Scan(
		&observed.state, &observed.class, &observed.preparationProfile, &started, &generation,
		&erasedCascade, &erasedGeneration, &observed.scope, &observed.fingerprint, &observed.fingerprintKeyVersion,
		&observed.retired, &observed.plan, &observed.declaration, &observed.resultVersion, &observed.result, &observed.until, &observed.now,
	)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizeMFAOTPInputResult{Status: UserAnonymizeMFAOTPInputAbsent}, nil
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	marked := erasedCascade != nil || erasedGeneration != nil
	plan, err := validateUserAnonymizeMFAOTPInput(scope, original, observed, marked)
	if err != nil {
		return zero, err
	}
	if started == nil || generation == nil {
		return zero, identity.ConflictError{}
	}
	start, startErr := strconv.ParseUint(*started, 10, 64)
	current, currentErr := strconv.ParseUint(*generation, 10, 64)
	if startErr != nil || currentErr != nil || start == 0 || current < start {
		return zero, identity.ConflictError{}
	}
	markerGeneration := strconv.FormatUint(scope.Generation, 10)
	if marked {
		if erasedCascade == nil || *erasedCascade != string(scope.CascadeID) || erasedGeneration == nil || *erasedGeneration != markerGeneration {
			return zero, identity.ConflictError{}
		}
		return UserAnonymizeMFAOTPInputResult{Status: UserAnonymizeMFAOTPInputStaged}, nil
	}
	challengeID, err := identity.ParseCommandID(plan.OTP.ChallengeID)
	if err != nil || plan.MFACompletion.ContinuationVersion == ^uint64(0) {
		return zero, identity.ConflictError{}
	}
	challenge, _ := base64.RawURLEncoding.Strict().DecodeString(string(challengeID))
	var lineage bool
	err = tx.QueryRow(call, lockUserAnonymizeMFAOTPInputLineageSQL, string(scope.TenantID), string(plan.MFACompletion.ID), string(scope.UserID),
		plan.MFACompletion.ScopeDigest[:], strconv.FormatUint(plan.MFACompletion.ContinuationVersion+1, 10), challenge).Scan(&lineage)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return zero, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if !lineage {
		return zero, identity.ConflictError{}
	}
	update, err := tx.Exec(call, eraseUserAnonymizeMFAOTPInputSQL, string(scope.TenantID), key, string(scope.CascadeID), markerGeneration)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if update.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return UserAnonymizeMFAOTPInputResult{Status: UserAnonymizeMFAOTPInputStaged}, nil
}

func validateUserAnonymizeMFAOTPInput(scope UserAnonymizeCascadeScope, original identity.CommandID, observed commandObservation, marked bool) (CommandPlan, error) {
	fail := func() (CommandPlan, error) { return CommandPlan{}, identity.ConflictError{} }
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil || operation == nil || operation.OperationID != mfaOTPInputPurpose || !mfaCompletionOperation(*operation) ||
		binding.TenantID != scope.TenantID || binding.CommandID != original || binding.UserID != "" ||
		observed.retired || observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.preparationProfile == nil || *observed.preparationProfile != 4 || len(observed.fingerprint) != 32 ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > 1<<32-1 {
		return fail()
	}
	// Decode the terminal plan independently. A retained input wrapper is not a
	// final feature plan and cannot survive this canonical closed-plan decoder.
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	if err != nil || !validMFACompletionPlan(binding, plan) || plan.Feature.Operation != *operation || plan.CommandCounters == nil ||
		plan.MFACompletion.UserID != scope.UserID || len(plan.Audits) != 1 || plan.Audits[0].EventType != mfaOTPInputPurpose ||
		plan.Audits[0].RetentionClass != "protected" {
		return fail()
	}
	if marked {
		if !bytes.Equal(observed.plan, observed.declaration) {
			return fail()
		}
	} else {
		retained, declared, err := decodeMFAOTPPreparation(binding, [32]byte(observed.fingerprint), observed.declaration)
		defer func() {
			for i := range retained.Fields {
				clear(retained.Fields[i].Value.Bytes)
			}
		}()
		if err != nil {
			return fail()
		}
		encoded, err := encodeFeaturePlan(binding, [32]byte(observed.fingerprint), declared)
		defer clear(encoded)
		// Only originals whose canonical embedded declaration is exactly the
		// retained final plan are admitted; uncertain historical variants deny.
		if err != nil || !bytes.Equal(encoded, observed.plan) {
			return fail()
		}
	}
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID,
		ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID,
		AnonymousFlowID: binding.AnonymousFlowID, LinkMode: binding.LinkMode}
	receipt, err := commandReceipt(query, observed, nil)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != *operation {
		return fail()
	}
	return plan, nil
}

const lockUserAnonymizeMFAOTPInputSQL = `SELECT c.state,c.terminal_class,c.preparation_profile,
 c.preparation_started_generation::text,c.generation::text,c.mfa_otp_input_erased_cascade_id,c.mfa_otp_input_erased_generation::text,
 k.safe_fields,k.fingerprint,k.fingerprint_key_version,k.retired,
 CASE WHEN octet_length(c.command_plan) BETWEEN 1 AND 65536 THEN c.command_plan END,
 CASE WHEN octet_length(c.preparation_declaration) BETWEEN 1 AND 65536 THEN c.preparation_declaration END,
 c.result_version,c.result,c.lease_until,clock_timestamp()
 FROM identity.commands c JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='` + mfaOTPInputPurpose + `'
 FOR UPDATE OF c FOR SHARE OF k`

const lockUserAnonymizeMFAOTPInputLineageSQL = `SELECT true FROM identity_mfa.continuations c
 WHERE c.tenant_id=$1 AND c.continuation_id=$2 AND c.user_id=$3 AND c.scope_digest=$4
 AND c.state=3 AND c.version=$5::text::numeric AND c.otp_send_command_id=$6
 AND c.otp_send_factor_id IS NOT NULL FOR SHARE OF c`

const eraseUserAnonymizeMFAOTPInputSQL = `UPDATE identity.commands
 SET preparation_declaration=command_plan,mfa_otp_input_erased_cascade_id=$3,mfa_otp_input_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND command_id=$2 AND purpose='` + mfaOTPInputPurpose + `' AND state='committed'
 AND mfa_otp_input_erased_cascade_id IS NULL AND mfa_otp_input_erased_generation IS NULL
 AND preparation_declaration IS NOT NULL AND preparation_declaration<>command_plan`
