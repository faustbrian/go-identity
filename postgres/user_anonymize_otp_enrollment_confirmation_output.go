package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"math"
	"slices"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const otpEnrollmentConfirmationOutputPurpose = "identity.mfa.otp-verify"

// UserAnonymizeOTPEnrollmentConfirmationOutputSelection pins the trusted MFA consumer
// contract and retention revision frozen by the original cascade admission.
type UserAnonymizeOTPEnrollmentConfirmationOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeOTPEnrollmentConfirmationOutputStatus describes only the supplied original
// enrollment output, never factor revocation or MFA/account cleanup completion.
type UserAnonymizeOTPEnrollmentConfirmationOutputStatus uint8

const (
	// UserAnonymizeOTPEnrollmentConfirmationOutputStaged means the exact disposition was
	// staged in this transaction or the same committed disposition exists.
	UserAnonymizeOTPEnrollmentConfirmationOutputStaged UserAnonymizeOTPEnrollmentConfirmationOutputStatus = iota + 1
	// UserAnonymizeOTPEnrollmentConfirmationOutputHeld means the current hold prevented
	// inspection and mutation of the original generated output.
	UserAnonymizeOTPEnrollmentConfirmationOutputHeld
)

// UserAnonymizeOTPEnrollmentConfirmationOutputResult is provisional until the borrowing
// transaction commits. It never advances a cursor or acknowledges a consumer.
type UserAnonymizeOTPEnrollmentConfirmationOutputResult struct {
	Status UserAnonymizeOTPEnrollmentConfirmationOutputStatus
}

// StageUserAnonymizeOTPEnrollmentConfirmationOutputErasure clears only MFA's
// duplicate generated preparation for one exactly attributed committed initial
// OTP enrollment confirmation. The native retained activation origin, claim,
// receipt and frozen declaration must agree. Current factor state and last-send
// pointers are not historical ownership evidence. Missing attribution conflicts;
// it never proves absence. This operation neither reads nor changes OTP-owned
// challenge.consumer_envelope, native proof/factor, delivery or request custody.
//
// Install both UserAnonymizeOTPEnrollmentConfirmationOutputMigrationSource phases and
// upgrade replay readers before enabling disposition. Call first in a bounded
// primary transaction; the caller owns commit/rollback and must roll back on
// error. Locks remain until that transaction ends. Retry an uncertain commit
// with the same scope and original command. No generation or delivery occurs.
func StageUserAnonymizeOTPEnrollmentConfirmationOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizeOTPEnrollmentConfirmationOutputSelection) (UserAnonymizeOTPEnrollmentConfirmationOutputResult, error) {
	var zero UserAnonymizeOTPEnrollmentConfirmationOutputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_otp_enrollment_confirmation_output"}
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
		return UserAnonymizeOTPEnrollmentConfirmationOutputResult{Status: UserAnonymizeOTPEnrollmentConfirmationOutputHeld}, nil
	}
	var factor, current, before, authority string
	var output bool
	var started, provenance, erasedCascade, erasedGeneration *string
	observed := commandObservation{tenant: string(scope.TenantID), purpose: otpEnrollmentConfirmationOutputPurpose}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.declaration)
		clear(observed.result)
	}()
	err = tx.QueryRow(call, lockUserAnonymizeOTPEnrollmentConfirmationOutputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(
		&factor, &before, &authority, &observed.state, &observed.class, &output, &observed.preparationProfile, &started, &provenance,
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
	if err := validateOTPEnrollmentConfirmationOutputOrigin(scope, original, factor, before, authority, observed); err != nil {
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
		return UserAnonymizeOTPEnrollmentConfirmationOutputResult{Status: UserAnonymizeOTPEnrollmentConfirmationOutputStaged}, nil
	}
	if !output || provenance == nil || *provenance != *started {
		return zero, identity.ConflictError{}
	}
	update, err := tx.Exec(call, eraseUserAnonymizeOTPEnrollmentConfirmationOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), cascadeGeneration)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if update.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return UserAnonymizeOTPEnrollmentConfirmationOutputResult{Status: UserAnonymizeOTPEnrollmentConfirmationOutputStaged}, nil
}

func otpEnrollmentConfirmationOutputOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: otpEnrollmentConfirmationOutputPurpose, SchemaID: "mfa-otp-enrollment-confirm", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func validateOTPEnrollmentConfirmationOutputOrigin(scope UserAnonymizeCascadeScope, original identity.CommandID, factor, before, authority string, observed commandObservation) error {
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil || observed.retired || operation == nil || *operation != otpEnrollmentConfirmationOutputOperation() ||
		binding.TenantID != scope.TenantID || binding.UserID != scope.UserID || binding.CommandID != original || binding.RecordID != factor || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(scope.UserID) ||
		observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.preparationProfile == nil || *observed.preparationProfile != 4 || len(observed.fingerprint) != 32 ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > 1<<32-1 {
		return identity.ConflictError{}
	}
	rowVersion, rowErr := strconv.ParseUint(before, 10, 64)
	authorityVersion, authorityErr := strconv.ParseUint(authority, 10, 64)
	if rowErr != nil || rowVersion == 0 || rowVersion == math.MaxUint64 || authorityErr != nil || authorityVersion == 0 || authorityVersion == math.MaxUint64 {
		return identity.ConflictError{}
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	owner := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if err != nil || plan.Feature == nil || plan.Feature.Contributor != owner || plan.Feature.Operation != *operation || plan.SubjectType != "factor" ||
		plan.CommandCounters == nil || plan.Lifecycle == nil || *plan.Lifecycle != (LifecyclePlan{EventType: "factor.enrolled.v1", BeforeVersion: rowVersion, AfterVersion: rowVersion + 1}) ||
		plan.OTP == nil || plan.OTP.Mode != OTPConsume || plan.Capability != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.MFACompletion != nil || plan.MFAContinuation != nil || plan.CapabilityIssuance != nil ||
		len(plan.Audits) != 1 || !plan.Audits[0].Required || plan.Audits[0].RequiredRecordCount != 1 ||
		plan.Audits[0].EventType != otpEnrollmentConfirmationOutputPurpose || plan.Audits[0].RetentionClass != "protected" {
		return identity.ConflictError{}
	}
	// URI restoration adds exactly the native OTP participant and consuming
	// attempt to the frozen declaration (mfa/postgres/uri_phase.go). It does not
	// replace any original counter, lifecycle, audit or primary-session binding.
	otpOwner := otpDescriptor()
	count := 0
	for _, descriptor := range plan.Contributors {
		if descriptor == otpOwner {
			count++
		}
	}
	if count != 1 {
		return identity.ConflictError{}
	}
	declaration := plan
	declaration.Digest = [32]byte{}
	declaration.OTP = nil
	declaration.Contributors = slices.DeleteFunc(slices.Clone(plan.Contributors), func(d ContributorDescriptor) bool { return d == otpOwner })
	encoded, err := encodeFeaturePlan(binding, [32]byte(observed.fingerprint), declaration)
	defer clear(encoded)
	if err != nil || !bytes.Equal(encoded, observed.declaration) {
		return identity.ConflictError{}
	}
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID,
		ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID,
		AnonymousFlowID: binding.AnonymousFlowID, LinkMode: binding.LinkMode}
	receipt, err := commandReceipt(query, observed, nil)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != *operation {
		return identity.ConflictError{}
	}
	return nil
}

const lockUserAnonymizeOTPEnrollmentConfirmationOutputSQL = `SELECT f.factor_id,f.activation_before_version::text,f.activation_authority_before::text,c.state,c.terminal_class,c.preparation_ciphertext IS NOT NULL,
 c.preparation_profile,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.otp_enrollment_confirmation_output_erased_cascade_id,c.otp_enrollment_confirmation_output_erased_generation::text,
 k.safe_fields,k.fingerprint,k.fingerprint_key_version,k.retired,c.command_plan,c.preparation_declaration,c.result_version,c.result,
 c.lease_until,clock_timestamp(),c.generation::text
 FROM identity_mfa.otp_factors f
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(f.tenant_id,f.activation_purpose,f.activation_command_id)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE f.tenant_id=$1 AND f.activation_purpose='` + otpEnrollmentConfirmationOutputPurpose + `' AND f.activation_command_id=$2 AND f.user_id=$3
 AND f.created_purpose='identity.mfa.enable' AND f.confirmed_at IS NOT NULL
 AND f.activation_before_version IS NOT NULL AND f.activation_authority_before IS NOT NULL
 FOR UPDATE OF c FOR SHARE OF f`

const eraseUserAnonymizeOTPEnrollmentConfirmationOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 otp_enrollment_confirmation_output_erased_cascade_id=$3,otp_enrollment_confirmation_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + otpEnrollmentConfirmationOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND otp_enrollment_confirmation_output_erased_cascade_id IS NULL`

// The JSON projection makes intact/legacy installations without this optional
// marker fail closed without aborting their borrowing replay transaction.
const readErasedOTPEnrollmentConfirmationOutputSQL = `SELECT to_jsonb(c)->>'otp_enrollment_confirmation_output_erased_cascade_id',
 to_jsonb(c)->>'otp_enrollment_confirmation_output_erased_generation'
 FROM identity.commands c WHERE tenant_id=$1 AND purpose='` + otpEnrollmentConfirmationOutputPurpose + `' AND command_id=$2`
