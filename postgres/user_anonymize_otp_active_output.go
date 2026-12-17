package postgres

import (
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

// UserAnonymizeOTPActiveOutputSelection pins the original MFA consumer
// contract and retention policy frozen at anonymization admission.
type UserAnonymizeOTPActiveOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeOTPActiveOutputStatus describes only the original encrypted
// preparation output, not the proof record, factor or full MFA consumer.
type UserAnonymizeOTPActiveOutputStatus uint8

const (
	// UserAnonymizeOTPActiveOutputStaged means this transaction removed the
	// original envelope or observed its same-cascade immutable disposition.
	UserAnonymizeOTPActiveOutputStaged UserAnonymizeOTPActiveOutputStatus = iota + 1
	// UserAnonymizeOTPActiveOutputAbsent means no retained native origin
	// matches this subject and original command. It is not completion proof.
	UserAnonymizeOTPActiveOutputAbsent
	// UserAnonymizeOTPActiveOutputHeld means the current hold prevented inspection.
	UserAnonymizeOTPActiveOutputHeld
)

// UserAnonymizeOTPActiveOutputResult is provisional until the caller commits.
type UserAnonymizeOTPActiveOutputResult struct {
	Status UserAnonymizeOTPActiveOutputStatus
}

// StageUserAnonymizeOTPActiveOutputErasure clears the generated envelope
// retained by one original committed active OTP send or verify. It preserves
// the original command, receipt, proof row and factor. Historical recovery
// remains credential-free. It neither revokes a factor nor acknowledges MFA.
//
// Install and validate UserAnonymizeOTPActiveOutputMigrationSource and upgrade
// terminal replay readers before disposal. The caller owns a bounded primary
// transaction, must roll back on every error and should retry uncertainty in
// the same scope with the same original command. No credential is read,
// decrypted, returned or regenerated.
func StageUserAnonymizeOTPActiveOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID,
	selection UserAnonymizeOTPActiveOutputSelection) (UserAnonymizeOTPActiveOutputResult, error) {
	var zero UserAnonymizeOTPActiveOutputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_otp_active_output"}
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
		return UserAnonymizeOTPActiveOutputResult{Status: UserAnonymizeOTPActiveOutputHeld}, nil
	}

	var factor, currentGeneration string
	var output bool
	var started, provenance, erasedCascade, erasedGeneration *string
	observed := commandObservation{tenant: string(scope.TenantID), purpose: ""}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.declaration)
		clear(observed.result)
	}()
	err = tx.QueryRow(call, lockUserAnonymizeOTPActiveOutputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(
		&observed.purpose, &currentGeneration, &output, &started, &provenance, &erasedCascade, &erasedGeneration,
		&observed.state, &observed.class, &observed.preparationProfile, &observed.scope, &observed.fingerprint, &observed.fingerprintKeyVersion,
		&observed.retired, &observed.plan, &observed.declaration, &observed.resultVersion, &observed.result, &observed.until, &observed.now,
	)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizeOTPActiveOutputResult{Status: UserAnonymizeOTPActiveOutputAbsent}, nil
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	binding, _, decodeErr := decodeObservedScope(observed.scope)
	if decodeErr != nil {
		return zero, identity.ConflictError{}
	}
	factor = binding.RecordID
	if err := validateOTPActiveOutputOrigin(scope, original, factor, observed); err != nil {
		return zero, err
	}
	var nativeFactor string
	err = tx.QueryRow(call, lockUserAnonymizeOTPActiveFactorSQL, string(scope.TenantID), string(scope.UserID), factor, key, observed.purpose, string(original)).Scan(&nativeFactor)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if nativeFactor != factor {
		return zero, identity.ConflictError{}
	}
	if started == nil {
		return zero, identity.ConflictError{}
	}
	start, startErr := strconv.ParseUint(*started, 10, 64)
	current, currentErr := strconv.ParseUint(currentGeneration, 10, 64)
	if startErr != nil || start == 0 || currentErr != nil || current < start {
		return zero, identity.ConflictError{}
	}

	staged := UserAnonymizeOTPActiveOutputResult{Status: UserAnonymizeOTPActiveOutputStaged}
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
	tag, err := tx.Exec(call, eraseUserAnonymizeOTPActiveOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), generation, observed.purpose)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return staged, nil
}

func otpActiveOutputOperation(verify bool) identity.FeatureOperation {
	purpose, schema := "identity.mfa.otp-send", "mfa-otp-step-up-send"
	if verify {
		purpose, schema = "identity.mfa.otp-verify", "mfa-otp-step-up"
	}
	return identity.FeatureOperation{Owner: anonymizeFactorOwner, OperationID: purpose,
		SchemaID: schema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func validateOTPActiveOutputOrigin(scope UserAnonymizeCascadeScope, original identity.CommandID, factor string, observed commandObservation) error {
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil || observed.retired || operation == nil || (*operation != otpActiveOutputOperation(false) && *operation != otpActiveOutputOperation(true)) ||
		binding.TenantID != scope.TenantID || binding.UserID != scope.UserID || binding.CommandID != original ||
		binding.RecordID != factor || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(scope.UserID) ||
		observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.preparationProfile == nil || *observed.preparationProfile != 4 || len(observed.fingerprint) != 32 ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return identity.ConflictError{}
	}
	event := "otp.sent.v1"
	if *operation == otpActiveOutputOperation(true) {
		event = "factor.verified.v1"
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	owner := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if err != nil || plan.Feature == nil || plan.Feature.Contributor != owner || plan.Feature.Operation != *operation || plan.SubjectType != "factor" ||
		plan.CommandCounters == nil || plan.Lifecycle == nil || plan.Lifecycle.EventType != event ||
		plan.Lifecycle.BeforeVersion == 0 || plan.Lifecycle.BeforeVersion == math.MaxUint64 || plan.Lifecycle.AfterVersion != plan.Lifecycle.BeforeVersion+1 ||
		plan.Capability != nil || plan.RiskEvidence != nil || plan.MFACompletion != nil ||
		plan.MFAContinuation != nil || plan.CapabilityIssuance != nil ||
		len(plan.Audits) != 1 || !plan.Audits[0].Required || plan.Audits[0].EventType != operation.OperationID ||
		plan.Audits[0].RequiredRecordCount != 1 || plan.Audits[0].RetentionClass != "protected" {
		return identity.ConflictError{}
	}
	declaration, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.declaration)
	if err != nil || !preparationFinalDeclaration(binding, declaration, plan) ||
		(operation.OperationID == "identity.mfa.otp-send" && (plan.Delivery == nil || plan.OTP != nil)) ||
		(operation.OperationID == "identity.mfa.otp-verify" && (plan.OTP == nil || plan.OTP.Mode != OTPConsume || plan.Delivery != nil)) {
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

// Read only original metadata, never either encrypted input or output. The
// native send pointer is replaceable; it cannot identify historical sends.
const lockUserAnonymizeOTPActiveOutputSQL = `SELECT c.purpose,c.generation::text,c.preparation_ciphertext IS NOT NULL,
 c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.otp_active_output_erased_cascade_id,c.otp_active_output_erased_generation::text,
 c.state,c.terminal_class,c.preparation_profile,k.safe_fields,k.fingerprint,k.fingerprint_key_version,k.retired,
 c.command_plan,c.preparation_declaration,c.result_version,c.result,c.lease_until,clock_timestamp()
 FROM identity.commands c
 JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose IN ('identity.mfa.otp-send','identity.mfa.otp-verify')
 AND ((c.purpose='identity.mfa.otp-send' AND EXISTS (SELECT 1 FROM identity.request_key_mappings r WHERE r.tenant_id=c.tenant_id
 AND r.command_id=c.command_id AND r.route_id=c.purpose AND r.actor_kind='user' AND r.actor_id=$3 AND r.method='POST'))
 OR c.purpose='identity.mfa.otp-verify')
 FOR UPDATE OF c FOR SHARE OF k`

const lockUserAnonymizeOTPActiveFactorSQL = `SELECT f.factor_id FROM identity_mfa.otp_factors f
 WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.factor_id=$3
 AND ($5::text='identity.mfa.otp-send' OR EXISTS (
 SELECT 1 FROM identity_mfa.otp_factor_verifications v WHERE v.tenant_id=f.tenant_id AND v.user_id=f.user_id
 AND v.factor_id=f.factor_id AND v.command_id=$4 AND v.purpose=$5 AND v.proof_id=$6 FOR SHARE OF v))
 FOR SHARE OF f`

const eraseUserAnonymizeOTPActiveOutputSQL = `UPDATE identity.commands
 SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 otp_active_output_erased_cascade_id=$3,otp_active_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND command_id=$2 AND purpose=$5 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND otp_active_output_erased_cascade_id IS NULL`

const readErasedOTPActiveOutputSQL = `SELECT to_jsonb(c)->>'otp_active_output_erased_cascade_id',
 to_jsonb(c)->>'otp_active_output_erased_generation'
 FROM identity.commands c WHERE tenant_id=$1 AND purpose IN ('identity.mfa.otp-send','identity.mfa.otp-verify') AND command_id=$2`
