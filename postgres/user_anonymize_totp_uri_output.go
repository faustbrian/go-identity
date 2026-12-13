package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeTOTPURIOutputSelection is the trusted installed MFA consumer
// contract and retention policy revision, never selected by a caller event.
type UserAnonymizeTOTPURIOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeTOTPURIOutputStatus describes the borrowed transaction's result.
type UserAnonymizeTOTPURIOutputStatus uint8

const (
	// UserAnonymizeTOTPURIOutputHeld means the current hold prevented inspection.
	UserAnonymizeTOTPURIOutputHeld UserAnonymizeTOTPURIOutputStatus = iota + 1
	// UserAnonymizeTOTPURIOutputAbsent means no matching native reveal origin.
	UserAnonymizeTOTPURIOutputAbsent
	// UserAnonymizeTOTPURIOutputStaged means disposal or the exact prior marker.
	UserAnonymizeTOTPURIOutputStaged
)

// UserAnonymizeTOTPURIOutputResult contains no URI, proof or original identity.
type UserAnonymizeTOTPURIOutputResult struct {
	Status UserAnonymizeTOTPURIOutputStatus
}

// StageUserAnonymizeTOTPURIOutputErasure erases the sealed generated output of
// one original committed TOTP provisioning reveal. It preserves the factor,
// original command inputs, plan, receipt and historical recovery. It neither
// reveals credentials, acknowledges MFA, nor marks account cleanup complete.
//
// Install and validate UserAnonymizeTOTPURIOutputMigrationSource and upgrade
// terminal replay readers before activation. A finite caller-owned primary
// transaction owns commit and must roll back every error. Retry uncertainty in
// the same scope with the same original command. A hold returns before reading
// the original or requiring optional disposal schema.
func StageUserAnonymizeTOTPURIOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizeTOTPURIOutputSelection) (UserAnonymizeTOTPURIOutputResult, error) {
	var zero UserAnonymizeTOTPURIOutputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_totp_uri_output"}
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
		return UserAnonymizeTOTPURIOutputResult{Status: UserAnonymizeTOTPURIOutputHeld}, nil
	}

	var factor, currentGeneration string
	var revealVersion *string
	var consumed, output bool
	var started, provenance, erasedCascade, erasedGeneration *string
	observed := commandObservation{tenant: string(scope.TenantID), purpose: totpURIOutputPurpose}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.declaration)
		clear(observed.result)
	}()
	err = tx.QueryRow(call, lockUserAnonymizeTOTPURIOutputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(
		&factor, &revealVersion, &consumed, &output, &observed.state, &observed.class,
		&observed.preparationProfile, &started, &provenance, &erasedCascade, &erasedGeneration,
		&observed.scope, &observed.fingerprint, &observed.fingerprintKeyVersion, &observed.retired,
		&observed.plan, &observed.declaration, &observed.resultVersion, &observed.result, &observed.until, &observed.now, &currentGeneration,
	)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizeTOTPURIOutputResult{Status: UserAnonymizeTOTPURIOutputAbsent}, nil
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if !consumed || revealVersion == nil || started == nil {
		return zero, identity.ConflictError{}
	}
	if err := validateTOTPURIOutputOrigin(scope, original, factor, *revealVersion, observed); err != nil {
		return zero, err
	}
	start, startErr := strconv.ParseUint(*started, 10, 64)
	current, generationErr := strconv.ParseUint(currentGeneration, 10, 64)
	if startErr != nil || start == 0 || generationErr != nil || current < start {
		return zero, identity.ConflictError{}
	}
	stage := UserAnonymizeTOTPURIOutputResult{Status: UserAnonymizeTOTPURIOutputStaged}
	cascadeGeneration := strconv.FormatUint(scope.Generation, 10)
	if erasedCascade != nil || erasedGeneration != nil {
		sameMarker := erasedCascade != nil && *erasedCascade == string(scope.CascadeID) && erasedGeneration != nil && *erasedGeneration == cascadeGeneration
		if output || provenance != nil || !sameMarker {
			return zero, identity.ConflictError{}
		}
		return stage, nil
	}
	if !output || provenance == nil || *provenance != *started {
		return zero, identity.ConflictError{}
	}
	tag, err := tx.Exec(call, eraseUserAnonymizeTOTPURIOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), cascadeGeneration)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return stage, nil
}

func totpURIOutputOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: totpURIOutputPurpose, SchemaID: "mfa-totp-uri", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func validateTOTPURIOutputOrigin(scope UserAnonymizeCascadeScope, original identity.CommandID, factor, revealVersion string, observed commandObservation) error {
	before, versionErr := strconv.ParseUint(revealVersion, 10, 64)
	binding, operation, err := decodeObservedScope(observed.scope)
	if versionErr != nil || before == 0 || before == math.MaxUint64 || err != nil || observed.retired || operation == nil || *operation != totpURIOutputOperation() ||
		binding.TenantID != scope.TenantID || binding.UserID != scope.UserID || binding.CommandID != original || binding.RecordID != factor ||
		observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.preparationProfile == nil || *observed.preparationProfile != 4 || len(observed.fingerprint) != 32 ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > 1<<32-1 {
		return identity.ConflictError{}
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	owner := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if err != nil || plan.Feature == nil || plan.Feature.Contributor != owner || plan.Feature.Operation != *operation || plan.SubjectType != "factor" ||
		plan.CommandCounters == nil || plan.Lifecycle == nil || *plan.Lifecycle != (LifecyclePlan{EventType: "factor.uri-revealed.v1", BeforeVersion: before, AfterVersion: before + 1}) ||
		plan.Capability != nil || plan.OTP != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.MFACompletion != nil || plan.MFAContinuation != nil || plan.CapabilityIssuance != nil ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != totpURIOutputPurpose || plan.Audits[0].RetentionClass != "protected" ||
		!bytes.Equal(observed.plan, observed.declaration) {
		return identity.ConflictError{}
	}
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID,
		ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID,
		AnonymousFlowID: binding.AnonymousFlowID, LinkMode: binding.LinkMode}
	receipt, err := commandReceipt(query, observed, nil)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != *operation ||
		receipt.Feature.BeforeVersion != before || receipt.Feature.AfterVersion != before+1 {
		return identity.ConflictError{}
	}
	return nil
}

const lockUserAnonymizeTOTPURIOutputSQL = `SELECT f.factor_id,f.reveal_before_version::text,f.reveal_consumed,c.preparation_ciphertext IS NOT NULL,
 c.state,c.terminal_class,c.preparation_profile,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.totp_uri_output_erased_cascade_id,c.totp_uri_output_erased_generation::text,k.safe_fields,k.fingerprint,k.fingerprint_key_version,k.retired,
 c.command_plan,c.preparation_declaration,c.result_version,c.result,c.lease_until,clock_timestamp(),c.generation::text
 FROM identity_mfa.totp_factors f
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(f.tenant_id,f.reveal_purpose,f.reveal_command_id)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE f.tenant_id=$1 AND f.reveal_purpose='` + totpURIOutputPurpose + `' AND f.reveal_command_id=$2 AND f.user_id=$3
 FOR UPDATE OF c FOR SHARE OF f`

const eraseUserAnonymizeTOTPURIOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 totp_uri_output_erased_cascade_id=$3,totp_uri_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + totpURIOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND totp_uri_output_erased_cascade_id IS NULL`

// Probe an optional marker without aborting a legacy reader's transaction.
const readErasedTOTPURIOutputSQL = `SELECT to_jsonb(c)->>'totp_uri_output_erased_cascade_id',
 to_jsonb(c)->>'totp_uri_output_erased_generation'
 FROM identity.commands c WHERE tenant_id=$1 AND purpose='` + totpURIOutputPurpose + `' AND command_id=$2`
