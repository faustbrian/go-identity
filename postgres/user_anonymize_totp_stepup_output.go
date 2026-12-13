package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeTOTPStepUpOutputSelection pins the original MFA consumer
// contract and retention policy frozen at anonymization admission.
type UserAnonymizeTOTPStepUpOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeTOTPStepUpOutputStatus describes only the original encrypted
// preparation output, not the proof record, factor or full MFA consumer.
type UserAnonymizeTOTPStepUpOutputStatus uint8

const (
	// UserAnonymizeTOTPStepUpOutputStaged means this transaction removed the
	// original envelope or observed its same-cascade immutable disposition.
	UserAnonymizeTOTPStepUpOutputStaged UserAnonymizeTOTPStepUpOutputStatus = iota + 1
	// UserAnonymizeTOTPStepUpOutputAbsent means no retained native origin
	// matches this subject and original command. It is not completion proof.
	UserAnonymizeTOTPStepUpOutputAbsent
	// UserAnonymizeTOTPStepUpOutputHeld means the current hold prevented inspection.
	UserAnonymizeTOTPStepUpOutputHeld
)

// UserAnonymizeTOTPStepUpOutputResult is provisional until the caller commits.
type UserAnonymizeTOTPStepUpOutputResult struct {
	Status UserAnonymizeTOTPStepUpOutputStatus
}

// StageUserAnonymizeTOTPStepUpOutputErasure clears the copied factor envelope
// retained by one original committed authenticated TOTP step-up. It preserves
// the original command, receipt, proof row and factor. Historical recovery
// remains credential-free. It neither revokes a factor nor acknowledges MFA.
//
// Install and validate UserAnonymizeTOTPStepUpOutputMigrationSource and upgrade
// terminal replay readers before disposal. The caller owns a bounded primary
// transaction, must roll back on every error and should retry uncertainty in
// the same scope with the same original command. No credential is read,
// decrypted, returned or regenerated.
func StageUserAnonymizeTOTPStepUpOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID,
	selection UserAnonymizeTOTPStepUpOutputSelection) (UserAnonymizeTOTPStepUpOutputResult, error) {
	var zero UserAnonymizeTOTPStepUpOutputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_totp_stepup_output"}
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
	if nilQueryDependency(tx) {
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
		return UserAnonymizeTOTPStepUpOutputResult{Status: UserAnonymizeTOTPStepUpOutputHeld}, nil
	}

	var factor, currentGeneration string
	var output bool
	var started, provenance, erasedCascade, erasedGeneration *string
	observed := commandObservation{tenant: string(scope.TenantID), purpose: totpStepUpOutputPurpose}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.declaration)
		clear(observed.result)
	}()
	err = tx.QueryRow(call, lockUserAnonymizeTOTPStepUpOutputSQL, string(scope.TenantID), key, string(scope.UserID), string(original)).Scan(
		&factor, &currentGeneration, &output, &started, &provenance, &erasedCascade, &erasedGeneration,
		&observed.state, &observed.class, &observed.preparationProfile, &observed.scope, &observed.fingerprint, &observed.fingerprintKeyVersion,
		&observed.retired, &observed.plan, &observed.declaration, &observed.resultVersion, &observed.result, &observed.until, &observed.now,
	)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizeTOTPStepUpOutputResult{Status: UserAnonymizeTOTPStepUpOutputAbsent}, nil
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if err := validateTOTPStepUpOutputOrigin(scope, original, factor, observed); err != nil {
		return zero, err
	}
	if started == nil {
		return zero, identity.ConflictError{}
	}
	start, startErr := strconv.ParseUint(*started, 10, 64)
	current, currentErr := strconv.ParseUint(currentGeneration, 10, 64)
	if startErr != nil || start == 0 || currentErr != nil || current < start {
		return zero, identity.ConflictError{}
	}

	staged := UserAnonymizeTOTPStepUpOutputResult{Status: UserAnonymizeTOTPStepUpOutputStaged}
	generation := strconv.FormatUint(scope.Generation, 10)
	if erasedCascade != nil || erasedGeneration != nil {
		sameMarker := erasedCascade != nil && *erasedCascade == string(scope.CascadeID) && erasedGeneration != nil && *erasedGeneration == generation
		if output || provenance != nil || !sameMarker {
			return zero, identity.ConflictError{}
		}
		return staged, nil
	}
	if !output || provenance == nil || *provenance != *started {
		return zero, identity.ConflictError{}
	}
	tag, err := tx.Exec(call, eraseUserAnonymizeTOTPStepUpOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), generation)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return staged, nil
}

func totpStepUpOutputOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: anonymizeFactorOwner, OperationID: totpStepUpOutputPurpose,
		SchemaID: "mfa-totp-step-up", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func validateTOTPStepUpOutputOrigin(scope UserAnonymizeCascadeScope, original identity.CommandID, factor string, observed commandObservation) error {
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil || observed.retired || operation == nil || *operation != totpStepUpOutputOperation() ||
		binding.TenantID != scope.TenantID || binding.UserID != scope.UserID || binding.CommandID != original ||
		binding.RecordID != factor || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(scope.UserID) ||
		observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.preparationProfile == nil || *observed.preparationProfile != 4 || len(observed.fingerprint) != 32 ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return identity.ConflictError{}
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	owner := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if err != nil || plan.Feature == nil || plan.Feature.Contributor != owner || plan.Feature.Operation != *operation || plan.SubjectType != "factor" ||
		plan.CommandCounters == nil || plan.Lifecycle == nil || plan.Lifecycle.EventType != "factor.verified.v1" ||
		plan.Lifecycle.BeforeVersion == 0 || plan.Lifecycle.BeforeVersion == math.MaxUint64 || plan.Lifecycle.AfterVersion != plan.Lifecycle.BeforeVersion+1 ||
		plan.Capability != nil || plan.OTP != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.MFACompletion != nil ||
		plan.MFAContinuation != nil || plan.CapabilityIssuance != nil ||
		len(plan.Audits) != 1 || !plan.Audits[0].Required || plan.Audits[0].EventType != totpStepUpOutputPurpose ||
		plan.Audits[0].RequiredRecordCount != 1 || plan.Audits[0].RetentionClass != "protected" || !bytes.Equal(observed.plan, observed.declaration) {
		return identity.ConflictError{}
	}
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID,
		ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID}
	receipt, err := commandReceipt(query, observed, nil)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != *operation {
		return identity.ConflictError{}
	}
	return nil
}

// The native proof row retains original attribution after its signed record is
// disposed. Do not select either secret-bearing column: only its presence is
// needed here, and current factor versions can advance independently.
const lockUserAnonymizeTOTPStepUpOutputSQL = `SELECT v.factor_id,c.generation::text,c.preparation_ciphertext IS NOT NULL,
 c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.totp_stepup_output_erased_cascade_id,c.totp_stepup_output_erased_generation::text,
 c.state,c.terminal_class,c.preparation_profile,k.safe_fields,k.fingerprint,k.fingerprint_key_version,k.retired,
 c.command_plan,c.preparation_declaration,c.result_version,c.result,c.lease_until,clock_timestamp()
 FROM identity_mfa.factor_verifications v
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(v.tenant_id,v.purpose,v.command_id)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE v.tenant_id=$1 AND v.purpose='` + totpStepUpOutputPurpose + `' AND v.command_id=$2 AND v.user_id=$3 AND v.proof_id=$4
 FOR UPDATE OF c FOR SHARE OF v`

const eraseUserAnonymizeTOTPStepUpOutputSQL = `UPDATE identity.commands
 SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 totp_stepup_output_erased_cascade_id=$3,totp_stepup_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + totpStepUpOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND totp_stepup_output_erased_cascade_id IS NULL`

// Missing optional columns remain compatible with older installed schemas.
const readErasedTOTPStepUpOutputSQL = `SELECT to_jsonb(c)->>'totp_stepup_output_erased_cascade_id',
 to_jsonb(c)->>'totp_stepup_output_erased_generation'
 FROM identity.commands c WHERE tenant_id=$1 AND purpose='` + totpStepUpOutputPurpose + `' AND command_id=$2`
