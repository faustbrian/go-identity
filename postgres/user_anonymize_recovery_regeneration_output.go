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

const recoveryRegenerationOutputPurpose = "identity.mfa.recovery-regenerate"

// UserAnonymizeRecoveryRegenerationOutputSelection pins the MFA contract and
// retention revision frozen by the original anonymization admission.
type UserAnonymizeRecoveryRegenerationOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeRecoveryRegenerationOutputStatus describes only the original
// generated output, not the recovery set or the full MFA consumer.
type UserAnonymizeRecoveryRegenerationOutputStatus uint8

const (
	// UserAnonymizeRecoveryRegenerationOutputStaged means this transaction
	// staged removal or confirmed the same committed disposition.
	UserAnonymizeRecoveryRegenerationOutputStaged UserAnonymizeRecoveryRegenerationOutputStatus = iota + 1
	// UserAnonymizeRecoveryRegenerationOutputAbsent means the supplied original
	// is not a native regeneration command owned by the admitted subject.
	UserAnonymizeRecoveryRegenerationOutputAbsent
	// UserAnonymizeRecoveryRegenerationOutputHeld means the current hold
	// prevented inspection and mutation of generated output.
	UserAnonymizeRecoveryRegenerationOutputHeld
)

// UserAnonymizeRecoveryRegenerationOutputResult is provisional until the
// caller commits. It never acknowledges the MFA consumer.
type UserAnonymizeRecoveryRegenerationOutputResult struct {
	Status UserAnonymizeRecoveryRegenerationOutputStatus
}

// StageUserAnonymizeRecoveryRegenerationOutputErasure clears the generated
// envelope of one known committed native regeneration. It preserves the
// original receipt, retained request input, recovery-set and code history.
// Historical recovery is credential-free; execution cannot reconstruct a
// disposed original envelope.
//
// Install both disposition migrations first. Call in a bounded primary
// transaction and roll back on error. Retry uncertainty with the same scope
// and original command. This does not generate codes or change session state.
func StageUserAnonymizeRecoveryRegenerationOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID,
	selection UserAnonymizeRecoveryRegenerationOutputSelection) (UserAnonymizeRecoveryRegenerationOutputResult, error) {
	var zero UserAnonymizeRecoveryRegenerationOutputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_recovery_regeneration_output"}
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
		return UserAnonymizeRecoveryRegenerationOutputResult{Status: UserAnonymizeRecoveryRegenerationOutputHeld}, nil
	}
	var setID, setVersion, generation string
	var output bool
	var started, provenance, erasedCascade, erasedGeneration *string
	observed := commandObservation{tenant: string(scope.TenantID), purpose: recoveryRegenerationOutputPurpose}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.declaration)
		clear(observed.result)
	}()
	err = tx.QueryRow(call, lockUserAnonymizeRecoveryRegenerationOutputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(
		&setID, &setVersion, &generation, &output, &started, &provenance, &erasedCascade, &erasedGeneration,
		&observed.state, &observed.class, &observed.preparationProfile, &observed.scope, &observed.fingerprint, &observed.fingerprintKeyVersion,
		&observed.retired, &observed.plan, &observed.declaration, &observed.resultVersion, &observed.result, &observed.until, &observed.now,
	)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizeRecoveryRegenerationOutputResult{Status: UserAnonymizeRecoveryRegenerationOutputAbsent}, nil
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	binding, _, err := decodeObservedScope(observed.scope)
	if err == nil && binding.UserID != scope.UserID {
		return UserAnonymizeRecoveryRegenerationOutputResult{Status: UserAnonymizeRecoveryRegenerationOutputAbsent}, nil
	}
	if err := validateRecoveryRegenerationOutputOrigin(scope, original, setID, setVersion, observed); err != nil {
		return zero, err
	}
	if started == nil {
		return zero, identity.ConflictError{}
	}
	start, startErr := strconv.ParseUint(*started, 10, 64)
	current, currentErr := strconv.ParseUint(generation, 10, 64)
	if startErr != nil || start == 0 || currentErr != nil || current < start {
		return zero, identity.ConflictError{}
	}
	cascadeGeneration := strconv.FormatUint(scope.Generation, 10)
	if erasedCascade != nil || erasedGeneration != nil {
		sameMarker := erasedCascade != nil && *erasedCascade == string(scope.CascadeID) && erasedGeneration != nil && *erasedGeneration == cascadeGeneration
		if output || provenance != nil || !sameMarker {
			return zero, identity.ConflictError{}
		}
		return UserAnonymizeRecoveryRegenerationOutputResult{Status: UserAnonymizeRecoveryRegenerationOutputStaged}, nil
	}
	if !output || provenance == nil || *provenance != *started {
		return zero, identity.ConflictError{}
	}
	tag, err := tx.Exec(call, eraseUserAnonymizeRecoveryRegenerationOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), cascadeGeneration)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return UserAnonymizeRecoveryRegenerationOutputResult{Status: UserAnonymizeRecoveryRegenerationOutputStaged}, nil
}

func recoveryRegenerationOutputOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: recoveryRegenerationOutputPurpose,
		SchemaID: "mfa-recovery-regenerate", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func validateRecoveryRegenerationOutputOrigin(scope UserAnonymizeCascadeScope, original identity.CommandID, setID, setVersion string, observed commandObservation) error {
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil || observed.retired || operation == nil || *operation != recoveryRegenerationOutputOperation() ||
		binding.TenantID != scope.TenantID || binding.UserID != scope.UserID || binding.CommandID != original ||
		binding.RecordID != string(scope.UserID) || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(scope.UserID) ||
		setID != string(original) || observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.preparationProfile == nil || *observed.preparationProfile != 4 || len(observed.fingerprint) != 32 ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return identity.ConflictError{}
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	owner := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if err != nil || plan.Feature == nil || plan.Feature.Contributor != owner || plan.Feature.Operation != *operation || plan.SubjectType != "user" ||
		plan.CommandCounters == nil || plan.Lifecycle == nil || plan.Lifecycle.EventType != "factor.recovery-regenerated.v1" ||
		plan.Lifecycle.BeforeVersion == 0 || plan.Lifecycle.BeforeVersion == math.MaxUint64 || plan.Lifecycle.AfterVersion != plan.Lifecycle.BeforeVersion+1 ||
		setVersion != strconv.FormatUint(plan.Lifecycle.AfterVersion, 10) ||
		plan.Capability != nil || plan.OTP != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.MFACompletion != nil ||
		plan.MFAContinuation != nil || plan.CapabilityIssuance != nil ||
		len(plan.Audits) != 1 || !plan.Audits[0].Required || plan.Audits[0].EventType != recoveryRegenerationOutputPurpose ||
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

// The native creation tuple is unique and stable even after the set retires.
// The outer row lets us deny inconsistent native custody instead of treating
// a missing set on an owned regeneration command as a clean absence.
const lockUserAnonymizeRecoveryRegenerationOutputSQL = `SELECT COALESCE(r.set_id,''),COALESCE(r.set_version::text,''),c.generation::text,
 c.preparation_ciphertext IS NOT NULL,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.recovery_regeneration_output_erased_cascade_id,c.recovery_regeneration_output_erased_generation::text,
 c.state,c.terminal_class,c.preparation_profile,k.safe_fields,k.fingerprint,k.fingerprint_key_version,k.retired,
 c.command_plan,c.preparation_declaration,c.result_version,c.result,c.lease_until,clock_timestamp()
 FROM identity.commands c JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 LEFT JOIN LATERAL (SELECT s.set_id,s.set_version FROM identity_mfa.recovery_sets s
  WHERE s.tenant_id=c.tenant_id AND s.created_purpose=c.purpose AND s.created_command_id=c.command_id AND s.user_id=$3
  FOR SHARE OF s) r ON true
 WHERE c.tenant_id=$1 AND c.purpose='` + recoveryRegenerationOutputPurpose + `' AND c.command_id=$2
 FOR UPDATE OF c`

const eraseUserAnonymizeRecoveryRegenerationOutputSQL = `UPDATE identity.commands
 SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 recovery_regeneration_output_erased_cascade_id=$3,recovery_regeneration_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + recoveryRegenerationOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND recovery_regeneration_output_erased_cascade_id IS NULL`

// Missing optional columns remain compatible with older installed schemas.
// The reservation already holds the exact original command and claim.
const readErasedRecoveryRegenerationOutputSQL = `SELECT to_jsonb(c)->>'recovery_regeneration_output_erased_cascade_id',
 to_jsonb(c)->>'recovery_regeneration_output_erased_generation'
 FROM identity.commands c WHERE tenant_id=$1 AND purpose='` + recoveryRegenerationOutputPurpose + `' AND command_id=$2`
