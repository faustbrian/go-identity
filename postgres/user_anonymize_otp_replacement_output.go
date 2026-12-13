package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const otpReplacementOutputPurpose = "identity.mfa.factor-update"

// UserAnonymizeOTPReplacementOutputSelection pins the MFA contract and
// retention revision frozen by the original anonymization admission.
type UserAnonymizeOTPReplacementOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeOTPReplacementOutputStatus describes only the original
// generated output, not factor revocation or MFA/account cleanup completion.
type UserAnonymizeOTPReplacementOutputStatus uint8

const (
	// UserAnonymizeOTPReplacementOutputStaged means this transaction staged
	// removal or confirmed the same committed disposition.
	UserAnonymizeOTPReplacementOutputStaged UserAnonymizeOTPReplacementOutputStatus = iota + 1
	// UserAnonymizeOTPReplacementOutputAbsent means the supplied original has
	// no native OTP successor for this subject. TOTP is not OTP custody.
	UserAnonymizeOTPReplacementOutputAbsent
	// UserAnonymizeOTPReplacementOutputHeld means the current hold prevented
	// inspection and mutation of generated output.
	UserAnonymizeOTPReplacementOutputHeld
)

// UserAnonymizeOTPReplacementOutputResult is provisional until the caller
// commits. It never advances a cursor or acknowledges the MFA consumer.
type UserAnonymizeOTPReplacementOutputResult struct {
	Status UserAnonymizeOTPReplacementOutputStatus
}

// StageUserAnonymizeOTPReplacementOutputErasure clears generated recipient and
// recovery output of one known original committed native OTP replacement. It retains request
// input, start generation, declaration, claim, receipt, factor and recovery
// history. Native replacement effects and successor/recovery creation lineage
// must agree with the original committed plan; factor-update alone is not a
// replacement or method discriminator.
//
// Install both UserAnonymizeOTPReplacementOutputMigrationSource phases and
// upgrade replay readers before enabling disposition. Call first in a bounded
// primary transaction; the caller owns commit/rollback and must roll back on
// error. Locks remain until that transaction ends. Retry an uncertain commit
// with the same scope and original command. No generation or delivery occurs.
func StageUserAnonymizeOTPReplacementOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizeOTPReplacementOutputSelection) (UserAnonymizeOTPReplacementOutputResult, error) {
	var zero UserAnonymizeOTPReplacementOutputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_otp_replacement_output"}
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
		return UserAnonymizeOTPReplacementOutputResult{Status: UserAnonymizeOTPReplacementOutputHeld}, nil
	}
	var origin mfaReplacementOutputOrigin
	var current string
	var output bool
	var started, provenance, erasedCascade, erasedGeneration *string
	observed := commandObservation{tenant: string(scope.TenantID), purpose: otpReplacementOutputPurpose}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.declaration)
		clear(observed.result)
	}()
	err = tx.QueryRow(call, lockUserAnonymizeOTPReplacementOutputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(
		&origin.factor, &origin.predecessor, &origin.replacesVersion, &origin.before, &origin.after,
		&origin.beforeAuthority, &origin.afterAuthority, &origin.action, &origin.lineage,
		&observed.state, &observed.class, &output, &observed.preparationProfile, &started, &provenance,
		&erasedCascade, &erasedGeneration, &observed.scope, &observed.fingerprint, &observed.fingerprintKeyVersion,
		&observed.retired, &observed.plan, &observed.declaration, &observed.resultVersion, &observed.result,
		&observed.until, &observed.now, &current,
	)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizeOTPReplacementOutputResult{Status: UserAnonymizeOTPReplacementOutputAbsent}, nil
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	// The producer uses the same admitted plan/receipt for both methods.
	// OTP effect/proof/recovery lineage above supplies the method discriminator.
	if err := validateMFAReplacementOutputOrigin(scope, original, origin, observed); err != nil {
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
		return UserAnonymizeOTPReplacementOutputResult{Status: UserAnonymizeOTPReplacementOutputStaged}, nil
	}
	if !output || provenance == nil || *provenance != *started {
		return zero, identity.ConflictError{}
	}
	tag, err := tx.Exec(call, eraseUserAnonymizeOTPReplacementOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), cascadeGeneration)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return UserAnonymizeOTPReplacementOutputResult{Status: UserAnonymizeOTPReplacementOutputStaged}, nil
}

const lockUserAnonymizeOTPReplacementOutputSQL = `SELECT n.factor_id,n.replaces_factor_id,n.replaces_version::text,
 e.before_version::text,e.after_version::text,e.before_authority::text,e.after_authority::text,e.action,COALESCE(e.lineage,false),
 c.state,c.terminal_class,c.preparation_ciphertext IS NOT NULL,c.preparation_profile,
 c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.otp_replacement_output_erased_cascade_id,c.otp_replacement_output_erased_generation::text,
 k.safe_fields,k.fingerprint,k.fingerprint_key_version,k.retired,c.command_plan,c.preparation_declaration,c.result_version,c.result,
 c.lease_until,clock_timestamp(),c.generation::text
 FROM identity_mfa.otp_factors n
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(n.tenant_id,n.created_purpose,n.created_command_id)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 LEFT JOIN LATERAL (SELECT h.before_version,h.after_version,h.before_authority,h.after_authority,h.action,
  s.code_count BETWEEN 1 AND 64 AND s.code_count=(SELECT count(*) FROM identity_mfa.recovery_codes q
   WHERE q.tenant_id=s.tenant_id AND q.set_id=s.set_id) AS lineage
  FROM identity_mfa.otp_factor_update_effects h
  JOIN identity_mfa.otp_factor_verifications v ON v.tenant_id=h.tenant_id AND v.user_id=h.user_id AND v.proof_id=h.proof_id
   AND v.used_command_id=h.command_id AND v.used_purpose=h.purpose
  JOIN identity_mfa.recovery_sets s ON (s.tenant_id,s.created_purpose,s.created_command_id)=(n.tenant_id,n.created_purpose,n.created_command_id)
   AND s.user_id=n.user_id AND s.set_id=n.factor_id AND s.factor_id=n.factor_id AND s.factor_method='otp'
  WHERE h.tenant_id=n.tenant_id AND h.user_id=n.user_id AND h.command_id=n.created_command_id AND h.purpose=n.created_purpose
   AND h.replacement_factor_id=n.factor_id AND h.factor_id=n.replaces_factor_id
  FOR SHARE OF h,v,s) e ON true
 WHERE n.tenant_id=$1 AND n.created_purpose='` + otpReplacementOutputPurpose + `' AND n.created_command_id=$2 AND n.user_id=$3
 FOR UPDATE OF c FOR SHARE OF n`

const eraseUserAnonymizeOTPReplacementOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 otp_replacement_output_erased_cascade_id=$3,otp_replacement_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + otpReplacementOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND otp_replacement_output_erased_cascade_id IS NULL`

// Missing optional columns fail closed without aborting legacy replay readers.
const readErasedOTPReplacementOutputSQL = `SELECT to_jsonb(c)->>'otp_replacement_output_erased_cascade_id',
 to_jsonb(c)->>'otp_replacement_output_erased_generation'
 FROM identity.commands c WHERE tenant_id=$1 AND purpose='` + otpReplacementOutputPurpose + `' AND command_id=$2`
