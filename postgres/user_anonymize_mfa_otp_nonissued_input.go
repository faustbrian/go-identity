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

// StageUserAnonymizeMFAOTPNonissuedInputErasure disposes only the retained
// wrapper of an original native pre-generation counter denial. The original
// must be aborted/denied with no preparation start or output and immutable
// direct-subject attribution. Pending, started, abandoned and other terminal
// classes cannot use this transition. No session or receipt is generated.
//
// Install both additive nonissued-input migrations first. The caller owns a
// bounded primary transaction, must roll back every error and commits the
// provisional result. Retry uncertainty in the same scope/original. This does
// not acknowledge MFA or establish coverage of legacy/unattributed history.
func (c *Coordinator) StageUserAnonymizeMFAOTPNonissuedInputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizeMFAOTPInputSelection) (UserAnonymizeMFAOTPInputResult, error) {
	var zero UserAnonymizeMFAOTPInputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_mfa_otp_nonissued_input"}
	if ctx == nil || c == nil || c.registry == nil || nilQueryDependency(tx) {
		return zero, invalid
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if _, bounded := ctx.Deadline(); !bounded {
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
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	o := commandObservation{tenant: string(scope.TenantID), purpose: mfaOTPInputPurpose}
	defer func() { clear(o.scope); clear(o.fingerprint); clear(o.plan); clear(o.declaration); clear(o.result) }()
	var subject, cascade, generation *string
	var started, output, provenance, installed bool
	err = tx.QueryRow(call, lockMFAOTPNonissuedInputSQL, string(scope.TenantID), raw).Scan(
		&subject, &started, &output, &provenance, &installed, &cascade, &generation,
		&o.state, &o.class, &o.preparationProfile, &o.scope, &o.fingerprint, &o.fingerprintKeyVersion, &o.retired,
		&o.plan, &o.declaration, &o.resultVersion, &o.result, &o.until, &o.now)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizeMFAOTPInputResult{Status: UserAnonymizeMFAOTPInputAbsent}, nil
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if !installed {
		return zero, identity.UnavailableError{}
	}
	if subject == nil || *subject != string(scope.UserID) || started || output || provenance {
		return zero, identity.ConflictError{}
	}
	marked := cascade != nil || generation != nil
	if _, err := c.validateMFAOTPNonissuedInput(scope, original, o, marked); err != nil {
		return zero, err
	}
	wantGeneration := strconv.FormatUint(scope.Generation, 10)
	if marked {
		if cascade == nil || generation == nil || *cascade != string(scope.CascadeID) || *generation != wantGeneration {
			return zero, identity.ConflictError{}
		}
		return UserAnonymizeMFAOTPInputResult{Status: UserAnonymizeMFAOTPInputStaged}, nil
	}
	tag, err := tx.Exec(call, eraseMFAOTPNonissuedInputSQL, string(scope.TenantID), raw, string(scope.CascadeID), wantGeneration)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return UserAnonymizeMFAOTPInputResult{Status: UserAnonymizeMFAOTPInputStaged}, nil
}

func (c *Coordinator) validateMFAOTPNonissuedInput(scope UserAnonymizeCascadeScope, original identity.CommandID, observed commandObservation, marked bool) (CommandPlan, error) {
	fail := func() (CommandPlan, error) { return CommandPlan{}, identity.ConflictError{} }
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil || operation == nil || operation.OperationID != mfaOTPInputPurpose || !mfaCompletionOperation(*operation) ||
		binding.CommandID != original || binding.TenantID != scope.TenantID || binding.UserID != "" || observed.retired ||
		observed.state == nil || *observed.state != "aborted" || observed.class == nil || *observed.class != "denied" ||
		observed.preparationProfile == nil || *observed.preparationProfile != 4 || len(observed.fingerprint) != 32 ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > 1<<32-1 || c == nil || c.registry == nil {
		return fail()
	}
	if key := c.keys.retained[uint32(observed.fingerprintKeyVersion)]; key == ([32]byte{}) {
		return fail()
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	if err != nil || !validMFACompletionPlan(binding, plan) || plan.Feature.Operation != *operation || plan.CommandCounters == nil ||
		plan.MFACompletion.UserID != scope.UserID || len(plan.Audits) != 1 || !plan.Audits[0].Required ||
		plan.Audits[0].EventType != mfaOTPInputPurpose || plan.Audits[0].RetentionClass != "protected" {
		return fail()
	}
	if _, err := c.registry.selectFeatureOperation(*plan.Feature); err != nil {
		return fail()
	}
	if marked {
		if !bytes.Equal(observed.plan, observed.declaration) {
			return fail()
		}
	} else {
		retained, declaration, err := decodeMFAOTPPreparation(binding, [32]byte(observed.fingerprint), observed.declaration)
		defer func() {
			for i := range retained.Fields {
				clear(retained.Fields[i].Value.Bytes)
			}
		}()
		if err != nil {
			return fail()
		}
		encoded, err := encodeFeaturePlan(binding, [32]byte(observed.fingerprint), declaration)
		defer clear(encoded)
		if err != nil || !bytes.Equal(encoded, observed.plan) {
			return fail()
		}
	}
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID,
		ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID, AnonymousFlowID: binding.AnonymousFlowID, LinkMode: binding.LinkMode}
	receipt, err := commandReceipt(query, observed, nil)
	// A genuine terminal denial is returned with its original receipt and
	// Forbidden, not a nil error. Neither outcome in isolation proves it.
	if !errors.Is(err, identity.ForbiddenError{}) || receipt.Outcome != identity.CommitOutcomeNotCommitted || receipt.Feature == nil || receipt.Feature.Operation != *operation ||
		receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 0 {
		return fail()
	}
	return plan, nil
}

const lockMFAOTPNonissuedInputSQL = `SELECT to_jsonb(c)->>'mfa_direct_origin_subject_id',
 c.preparation_started_generation IS NOT NULL,c.preparation_ciphertext IS NOT NULL,c.preparation_ciphertext_generation IS NOT NULL,
 to_jsonb(c) ? 'mfa_otp_nonissued_input_erased_cascade_id' AND to_jsonb(c) ? 'mfa_otp_nonissued_input_erased_generation',
 to_jsonb(c)->>'mfa_otp_nonissued_input_erased_cascade_id',to_jsonb(c)->>'mfa_otp_nonissued_input_erased_generation',
 c.state,c.terminal_class,c.preparation_profile,k.safe_fields,k.fingerprint,k.fingerprint_key_version,k.retired,
 CASE WHEN octet_length(c.command_plan) BETWEEN 1 AND 65536 THEN c.command_plan END,
 CASE WHEN octet_length(c.preparation_declaration) BETWEEN 1 AND 65536 THEN c.preparation_declaration END,
 c.result_version,c.result,c.lease_until,clock_timestamp()
 FROM identity.commands c JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.mfa.otp-verify'
 FOR UPDATE OF c FOR SHARE OF k`

const eraseMFAOTPNonissuedInputSQL = `UPDATE identity.commands SET preparation_declaration=command_plan,
 mfa_otp_nonissued_input_erased_cascade_id=$3,mfa_otp_nonissued_input_erased_generation=$4::numeric
 WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.mfa.otp-verify' AND state='aborted' AND terminal_class='denied'
 AND mfa_otp_nonissued_input_erased_cascade_id IS NULL AND mfa_otp_nonissued_input_erased_generation IS NULL
 AND preparation_started_generation IS NULL AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND preparation_declaration IS NOT NULL AND preparation_declaration<>command_plan`

// Replay only after the existing original claim and reserveJournal receipt
// checks. A disposed terminal denial has no input to refreeze or regenerate;
// its exact persisted receipt remains authoritative, never a new admission.
func nonissuedMFAOTPInputTerminal(ctx context.Context, tx pgx.Tx, q claimRequest, r preparationReservation) (bool, error) {
	if q.feature == nil || q.purpose != mfaOTPInputPurpose || !mfaCompletionOperation(*q.feature) ||
		r.journal.disposition != journalTerminal || r.journal.result == nil || r.journal.result.Outcome != identity.CommitOutcomeNotCommitted {
		return false, nil
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(q.commandID))
	var disposed bool
	err := tx.QueryRow(ctx, `SELECT state='aborted' AND terminal_class='denied' AND preparation_profile=4
 AND preparation_started_generation IS NULL AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND command_plan IS NOT NULL AND preparation_declaration=command_plan
 AND to_jsonb(c)->>'mfa_direct_origin_subject_id' IS NOT NULL
 AND to_jsonb(c)->>'mfa_otp_nonissued_input_erased_cascade_id' IS NOT NULL
 AND to_jsonb(c)->>'mfa_otp_nonissued_input_erased_generation' IS NOT NULL
 FROM identity.commands c WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(q.tenant), q.purpose, raw).Scan(&disposed)
	if err != nil {
		return false, readFailure(ctx, err)
	}
	return disposed, nil
}
