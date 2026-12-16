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

const otpEnrollmentSendOutputPurpose = "identity.mfa.otp-send"

// UserAnonymizeOTPEnrollmentSendOutputSelection pins the existing MFA consumer
// contract and retention revision frozen by the original cascade admission.
type UserAnonymizeOTPEnrollmentSendOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeOTPEnrollmentSendOutputStatus describes only this original's
// generated output, never factor revocation or whole-MFA cleanup completion.
type UserAnonymizeOTPEnrollmentSendOutputStatus uint8

const (
	// UserAnonymizeOTPEnrollmentSendOutputStaged means disposal was staged or
	// the same committed disposition already exists.
	UserAnonymizeOTPEnrollmentSendOutputStaged UserAnonymizeOTPEnrollmentSendOutputStatus = iota + 1
	// UserAnonymizeOTPEnrollmentSendOutputHeld means the current hold prevented
	// inspection and mutation of the original generated output.
	UserAnonymizeOTPEnrollmentSendOutputHeld
)

// UserAnonymizeOTPEnrollmentSendOutputResult is provisional until the borrowing
// transaction commits. It never advances a cursor or acknowledges a consumer.
type UserAnonymizeOTPEnrollmentSendOutputResult struct {
	Status UserAnonymizeOTPEnrollmentSendOutputStatus
}

// StageUserAnonymizeOTPEnrollmentSendOutputErasure clears generated output of
// one known original committed native OTP enrollment-send. Its exact original
// mapped user actor, authenticated claim binding and enable-created OTP factor
// must agree. A later send does not replace this ownership. Step-up, replacement,
// confirmation, OTP login and unresolved originals conflict rather than becoming
// false absence. Request input, declaration, start, plan, claim, receipt, native
// OTP and delivery custody remain unchanged; no code or delivery is generated.
//
// Install and validate UserAnonymizeOTPEnrollmentSendOutputMigrationSource and
// upgrade terminal replay readers before activation. Call first in a bounded
// caller-owned primary transaction; the caller owns commit/rollback and must
// roll back every error. Locks live until that transaction ends. Retry an
// uncertain commit with the same scope and original command.
func StageUserAnonymizeOTPEnrollmentSendOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizeOTPEnrollmentSendOutputSelection) (UserAnonymizeOTPEnrollmentSendOutputResult, error) {
	var zero UserAnonymizeOTPEnrollmentSendOutputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_otp_enrollment_send_output"}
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
		return UserAnonymizeOTPEnrollmentSendOutputResult{Status: UserAnonymizeOTPEnrollmentSendOutputHeld}, nil
	}
	var output bool
	var current string
	var started, provenance, erasedCascade, erasedGeneration *string
	observed := commandObservation{tenant: string(scope.TenantID), purpose: otpEnrollmentSendOutputPurpose}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.declaration)
		clear(observed.result)
	}()
	err = tx.QueryRow(call, lockUserAnonymizeOTPEnrollmentSendOutputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(
		&observed.state, &observed.class, &output, &observed.preparationProfile, &started, &provenance,
		&erasedCascade, &erasedGeneration, &observed.scope, &observed.fingerprint, &observed.fingerprintKeyVersion,
		&observed.retired, &observed.plan, &observed.declaration, &observed.resultVersion, &observed.result,
		&observed.until, &observed.now, &current,
	)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return zero, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	binding, after, err := validateOTPEnrollmentSendOutputOrigin(scope, original, observed)
	if err != nil {
		return zero, err
	}
	// otp_send_execution.go replaces last_send_command_id on ordinary resends.
	// The original mapped claim's authenticated RecordID remains stable instead.
	var factorVersion string
	err = tx.QueryRow(call, lockUserAnonymizeOTPEnrollmentSendFactorSQL, string(scope.TenantID), string(scope.UserID), binding.RecordID).Scan(&factorVersion)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return zero, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	version, versionErr := strconv.ParseUint(factorVersion, 10, 64)
	if versionErr != nil || version < after || started == nil {
		return zero, identity.ConflictError{}
	}
	start, startErr := strconv.ParseUint(*started, 10, 64)
	generation, generationErr := strconv.ParseUint(current, 10, 64)
	if startErr != nil || start == 0 || generationErr != nil || generation < start {
		return zero, identity.ConflictError{}
	}
	cascadeGeneration := strconv.FormatUint(scope.Generation, 10)
	staged := UserAnonymizeOTPEnrollmentSendOutputResult{Status: UserAnonymizeOTPEnrollmentSendOutputStaged}
	if erasedCascade != nil || erasedGeneration != nil {
		sameMarker := erasedCascade != nil && *erasedCascade == string(scope.CascadeID) && erasedGeneration != nil && *erasedGeneration == cascadeGeneration
		if output || provenance != nil || !sameMarker {
			return zero, identity.ConflictError{}
		}
		return staged, nil
	}
	if !output || provenance == nil || *provenance != *started {
		return zero, identity.ConflictError{}
	}
	tag, err := tx.Exec(call, eraseUserAnonymizeOTPEnrollmentSendOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), cascadeGeneration)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return staged, nil
}

func otpEnrollmentSendOutputOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: otpEnrollmentSendOutputPurpose, SchemaID: "mfa-otp-send", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func validateOTPEnrollmentSendOutputOrigin(scope UserAnonymizeCascadeScope, original identity.CommandID, observed commandObservation) (identity.CommandBinding, uint64, error) {
	bad := func() (identity.CommandBinding, uint64, error) {
		return identity.CommandBinding{}, 0, identity.ConflictError{}
	}
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil || observed.retired || operation == nil || *operation != otpEnrollmentSendOutputOperation() ||
		binding.TenantID != scope.TenantID || binding.UserID != scope.UserID || binding.CommandID != original ||
		binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(scope.UserID) ||
		observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.preparationProfile == nil || *observed.preparationProfile != 4 || len(observed.fingerprint) != 32 ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return bad()
	}
	fp := [32]byte(observed.fingerprint)
	plan, err := decodeFeaturePlan(binding, fp, observed.plan)
	if err != nil || plan.Feature == nil || plan.Feature.Contributor != (ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) ||
		plan.Feature.Operation != *operation || plan.SubjectType != "factor" || plan.CommandCounters == nil || plan.Lifecycle == nil ||
		plan.Lifecycle.EventType != "otp.sent.v1" || plan.Lifecycle.BeforeVersion == 0 || plan.Lifecycle.BeforeVersion == math.MaxUint64 ||
		plan.Lifecycle.AfterVersion != plan.Lifecycle.BeforeVersion+1 || plan.Delivery == nil || len(plan.Delivery.Intents) != 1 ||
		plan.Capability != nil || plan.OTP != nil || plan.RiskEvidence != nil || plan.MFACompletion != nil || plan.MFAContinuation != nil || plan.CapabilityIssuance != nil ||
		len(plan.Audits) != 1 || !plan.Audits[0].Required || plan.Audits[0].RequiredRecordCount != 1 ||
		plan.Audits[0].EventType != otpEnrollmentSendOutputPurpose || plan.Audits[0].RetentionClass != "protected" {
		return bad()
	}
	declaration, err := decodeFeaturePlan(binding, fp, observed.declaration)
	if err != nil || !preparationFinalDeclaration(binding, declaration, plan) {
		return bad()
	}
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID,
		ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID,
		AnonymousFlowID: binding.AnonymousFlowID, LinkMode: binding.LinkMode}
	receipt, err := commandReceipt(query, observed, nil)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != *operation ||
		receipt.Feature.BeforeVersion != plan.Lifecycle.BeforeVersion || receipt.Feature.AfterVersion != plan.Lifecycle.AfterVersion {
		return bad()
	}
	return binding, plan.Lifecycle.AfterVersion, nil
}

const lockUserAnonymizeOTPEnrollmentSendOutputSQL = `SELECT c.state,c.terminal_class,c.preparation_ciphertext IS NOT NULL,
 c.preparation_profile,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.otp_enrollment_send_output_erased_cascade_id,c.otp_enrollment_send_output_erased_generation::text,
 k.safe_fields,k.fingerprint,k.fingerprint_key_version,k.retired,c.command_plan,c.preparation_declaration,c.result_version,c.result,
 c.lease_until,clock_timestamp(),c.generation::text
 FROM identity.commands c
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 JOIN identity.request_key_mappings r ON (r.tenant_id,r.command_id)=(c.tenant_id,c.command_id)
 WHERE c.tenant_id=$1 AND c.purpose='` + otpEnrollmentSendOutputPurpose + `' AND c.command_id=$2
 AND r.actor_kind='user' AND r.actor_id=$3 AND r.method='POST' AND r.route_id=c.purpose
 FOR UPDATE OF c FOR SHARE OF k,r`

const lockUserAnonymizeOTPEnrollmentSendFactorSQL = `SELECT row_version::text FROM identity_mfa.otp_factors
 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND created_purpose='identity.mfa.enable'
 FOR SHARE`

const eraseUserAnonymizeOTPEnrollmentSendOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 otp_enrollment_send_output_erased_cascade_id=$3,otp_enrollment_send_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + otpEnrollmentSendOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND otp_enrollment_send_output_erased_cascade_id IS NULL`

// Missing optional columns fail closed without aborting legacy replay readers.
const readErasedOTPEnrollmentSendOutputSQL = `SELECT to_jsonb(c)->>'otp_enrollment_send_output_erased_cascade_id',
 to_jsonb(c)->>'otp_enrollment_send_output_erased_generation'
 FROM identity.commands c WHERE tenant_id=$1 AND purpose='` + otpEnrollmentSendOutputPurpose + `' AND command_id=$2`
