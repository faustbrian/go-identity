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

const totpEnrollmentOutputPurpose = "identity.mfa.enable"

// UserAnonymizeTOTPEnrollmentOutputSelection pins the trusted MFA consumer
// contract and retention revision frozen by the original cascade admission.
type UserAnonymizeTOTPEnrollmentOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeTOTPEnrollmentOutputStatus describes only the supplied original
// enrollment output, never factor revocation or MFA/account cleanup completion.
type UserAnonymizeTOTPEnrollmentOutputStatus uint8

const (
	// UserAnonymizeTOTPEnrollmentOutputStaged means the exact disposition was
	// staged in this transaction or the same committed disposition exists.
	UserAnonymizeTOTPEnrollmentOutputStaged UserAnonymizeTOTPEnrollmentOutputStatus = iota + 1
	// UserAnonymizeTOTPEnrollmentOutputAbsent means this original command has
	// no native TOTP factor for the admitted subject. OTP is not TOTP custody.
	UserAnonymizeTOTPEnrollmentOutputAbsent
	// UserAnonymizeTOTPEnrollmentOutputHeld means the current hold prevented
	// inspection and mutation of the original generated output.
	UserAnonymizeTOTPEnrollmentOutputHeld
)

// UserAnonymizeTOTPEnrollmentOutputResult is provisional until the borrowing
// transaction commits. It never advances a cursor or acknowledges a consumer.
type UserAnonymizeTOTPEnrollmentOutputResult struct {
	Status UserAnonymizeTOTPEnrollmentOutputStatus
}

// StageUserAnonymizeTOTPEnrollmentOutputErasure clears only generated output
// of one known original committed native TOTP enrollment. Request input, the
// original start generation and declaration, claim, receipt, factor and recovery
// history are retained. The native unique creation origin and exact claim/plan
// must agree; the shared identity.mfa.enable purpose does not identify a method.
//
// Install both UserAnonymizeTOTPEnrollmentOutputMigrationSource phases and
// upgrade replay readers before enabling disposition. Call first in a bounded
// primary transaction; the caller owns commit/rollback and must roll back on
// error. Locks remain until that transaction ends. Retry an uncertain commit
// with the same scope and original command. No generation or delivery occurs.
func StageUserAnonymizeTOTPEnrollmentOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizeTOTPEnrollmentOutputSelection) (UserAnonymizeTOTPEnrollmentOutputResult, error) {
	var zero UserAnonymizeTOTPEnrollmentOutputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_totp_enrollment_output"}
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
	key, _ := base64.RawURLEncoding.DecodeString(string(original))
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, UserAnonymizeConsumerSelection{
		ID: anonymizeFactorOwner, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return UserAnonymizeTOTPEnrollmentOutputResult{Status: UserAnonymizeTOTPEnrollmentOutputHeld}, nil
	}
	var factor, current string
	var output bool
	var started, provenance, erasedCascade, erasedGeneration *string
	observed := commandObservation{tenant: string(scope.TenantID), purpose: totpEnrollmentOutputPurpose}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.declaration)
		clear(observed.result)
	}()
	err = tx.QueryRow(call, lockUserAnonymizeTOTPEnrollmentOutputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(
		&factor, &observed.state, &observed.class, &output, &observed.preparationProfile, &started, &provenance,
		&erasedCascade, &erasedGeneration, &observed.scope, &observed.fingerprint, &observed.fingerprintKeyVersion,
		&observed.retired, &observed.plan, &observed.declaration, &observed.resultVersion, &observed.result,
		&observed.until, &observed.now, &current,
	)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizeTOTPEnrollmentOutputResult{Status: UserAnonymizeTOTPEnrollmentOutputAbsent}, nil
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if err := validateTOTPEnrollmentOutputOrigin(scope, original, factor, observed); err != nil {
		return zero, err
	}
	if started == nil {
		return zero, identity.ConflictError{}
	}
	start, startErr := strconv.ParseUint(*started, 10, 64)
	generation, generationErr := strconv.ParseUint(current, 10, 64)
	if startErr != nil || start == 0 || generationErr != nil || generation < start {
		return zero, identity.ConflictError{}
	}
	cascadeGeneration := strconv.FormatUint(scope.Generation, 10)
	if erasedCascade != nil || erasedGeneration != nil {
		sameMarker := erasedCascade != nil && *erasedCascade == string(scope.CascadeID) && erasedGeneration != nil && *erasedGeneration == cascadeGeneration
		if output || provenance != nil || !sameMarker {
			return zero, identity.ConflictError{}
		}
		return UserAnonymizeTOTPEnrollmentOutputResult{Status: UserAnonymizeTOTPEnrollmentOutputStaged}, nil
	}
	if !output || provenance == nil || *provenance != *started {
		return zero, identity.ConflictError{}
	}
	update, err := tx.Exec(call, eraseUserAnonymizeTOTPEnrollmentOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), cascadeGeneration)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if update.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return UserAnonymizeTOTPEnrollmentOutputResult{Status: UserAnonymizeTOTPEnrollmentOutputStaged}, nil
}

func totpEnrollmentOutputOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: totpEnrollmentOutputPurpose, SchemaID: "mfa-enable", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func validateTOTPEnrollmentOutputOrigin(scope UserAnonymizeCascadeScope, original identity.CommandID, factor string, observed commandObservation) error {
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil || observed.retired || operation == nil || *operation != totpEnrollmentOutputOperation() ||
		binding.TenantID != scope.TenantID || binding.UserID != scope.UserID || binding.CommandID != original || binding.RecordID != factor ||
		observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.preparationProfile == nil || *observed.preparationProfile != 4 || len(observed.fingerprint) != 32 ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > 1<<32-1 {
		return identity.ConflictError{}
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	owner := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if err != nil || plan.Feature == nil || plan.Feature.Contributor != owner || plan.Feature.Operation != *operation || plan.SubjectType != "factor" ||
		plan.CommandCounters == nil || plan.Lifecycle == nil || *plan.Lifecycle != (LifecyclePlan{EventType: "factor.enrollment-created.v1", BeforeVersion: 0, AfterVersion: 1}) ||
		plan.Capability != nil || plan.OTP != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.MFACompletion != nil || plan.MFAContinuation != nil || plan.CapabilityIssuance != nil ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != totpEnrollmentOutputPurpose || plan.Audits[0].RetentionClass != "protected" ||
		!bytes.Equal(observed.plan, observed.declaration) {
		return identity.ConflictError{}
	}
	// Native TOTP RestoreFeaturePreparation returns its original p.plan
	// unchanged (mfa/postgres/enrollment_phase.go); OTP adds its own plan.
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID,
		ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID,
		AnonymousFlowID: binding.AnonymousFlowID, LinkMode: binding.LinkMode}
	receipt, err := commandReceipt(query, observed, nil)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != *operation {
		return identity.ConflictError{}
	}
	return nil
}

const lockUserAnonymizeTOTPEnrollmentOutputSQL = `SELECT f.factor_id,c.state,c.terminal_class,c.preparation_ciphertext IS NOT NULL,
 c.preparation_profile,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.totp_enrollment_output_erased_cascade_id,c.totp_enrollment_output_erased_generation::text,
 k.safe_fields,k.fingerprint,k.fingerprint_key_version,k.retired,c.command_plan,c.preparation_declaration,c.result_version,c.result,
 c.lease_until,clock_timestamp(),c.generation::text
 FROM identity_mfa.totp_factors f
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(f.tenant_id,f.created_purpose,f.created_command_id)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE f.tenant_id=$1 AND f.created_purpose='` + totpEnrollmentOutputPurpose + `' AND f.created_command_id=$2 AND f.user_id=$3
 FOR UPDATE OF c FOR SHARE OF f`

const eraseUserAnonymizeTOTPEnrollmentOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 totp_enrollment_output_erased_cascade_id=$3,totp_enrollment_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + totpEnrollmentOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND totp_enrollment_output_erased_cascade_id IS NULL`

// The JSON projection makes intact/legacy installations without this optional
// marker fail closed without aborting their borrowing replay transaction.
const readErasedTOTPEnrollmentOutputSQL = `SELECT to_jsonb(c)->>'totp_enrollment_output_erased_cascade_id',
 to_jsonb(c)->>'totp_enrollment_output_erased_generation'
 FROM identity.commands c WHERE tenant_id=$1 AND purpose='` + totpEnrollmentOutputPurpose + `' AND command_id=$2`
