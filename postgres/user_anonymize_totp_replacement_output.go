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

const totpReplacementOutputPurpose = "identity.mfa.factor-update"

// UserAnonymizeTOTPReplacementOutputSelection pins the MFA contract and
// retention revision frozen by the original anonymization admission.
type UserAnonymizeTOTPReplacementOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeTOTPReplacementOutputStatus describes only the original
// generated output, not factor revocation or MFA/account cleanup completion.
type UserAnonymizeTOTPReplacementOutputStatus uint8

const (
	// UserAnonymizeTOTPReplacementOutputStaged means this transaction staged
	// removal or confirmed the same committed disposition.
	UserAnonymizeTOTPReplacementOutputStaged UserAnonymizeTOTPReplacementOutputStatus = iota + 1
	// UserAnonymizeTOTPReplacementOutputAbsent means the supplied original has
	// no native TOTP successor for this subject. OTP is not TOTP custody.
	UserAnonymizeTOTPReplacementOutputAbsent
	// UserAnonymizeTOTPReplacementOutputHeld means the current hold prevented
	// inspection and mutation of generated output.
	UserAnonymizeTOTPReplacementOutputHeld
)

// UserAnonymizeTOTPReplacementOutputResult is provisional until the caller
// commits. It never advances a cursor or acknowledges the MFA consumer.
type UserAnonymizeTOTPReplacementOutputResult struct {
	Status UserAnonymizeTOTPReplacementOutputStatus
}

// StageUserAnonymizeTOTPReplacementOutputErasure clears only generated output
// of one known original committed native TOTP replacement. It retains request
// input, start generation, declaration, claim, receipt, factor and recovery
// history. Native replacement effects and successor/recovery creation lineage
// must agree with the original committed plan; factor-update alone is not a
// replacement or method discriminator.
//
// Install both UserAnonymizeTOTPReplacementOutputMigrationSource phases and
// upgrade replay readers before enabling disposition. Call first in a bounded
// primary transaction; the caller owns commit/rollback and must roll back on
// error. Locks remain until that transaction ends. Retry an uncertain commit
// with the same scope and original command. No generation or delivery occurs.
func StageUserAnonymizeTOTPReplacementOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizeTOTPReplacementOutputSelection) (UserAnonymizeTOTPReplacementOutputResult, error) {
	var zero UserAnonymizeTOTPReplacementOutputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_totp_replacement_output"}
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
		return UserAnonymizeTOTPReplacementOutputResult{Status: UserAnonymizeTOTPReplacementOutputHeld}, nil
	}
	var origin totpReplacementOutputOrigin
	var current string
	var output bool
	var started, provenance, erasedCascade, erasedGeneration *string
	observed := commandObservation{tenant: string(scope.TenantID), purpose: totpReplacementOutputPurpose}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.declaration)
		clear(observed.result)
	}()
	err = tx.QueryRow(call, lockUserAnonymizeTOTPReplacementOutputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(
		&origin.factor, &origin.predecessor, &origin.replacesVersion, &origin.before, &origin.after,
		&origin.beforeAuthority, &origin.afterAuthority, &origin.action, &origin.lineage,
		&observed.state, &observed.class, &output, &observed.preparationProfile, &started, &provenance,
		&erasedCascade, &erasedGeneration, &observed.scope, &observed.fingerprint, &observed.fingerprintKeyVersion,
		&observed.retired, &observed.plan, &observed.declaration, &observed.resultVersion, &observed.result,
		&observed.until, &observed.now, &current,
	)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizeTOTPReplacementOutputResult{Status: UserAnonymizeTOTPReplacementOutputAbsent}, nil
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if err := validateTOTPReplacementOutputOrigin(scope, original, origin, observed); err != nil {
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
		return UserAnonymizeTOTPReplacementOutputResult{Status: UserAnonymizeTOTPReplacementOutputStaged}, nil
	}
	if !output || provenance == nil || *provenance != *started {
		return zero, identity.ConflictError{}
	}
	tag, err := tx.Exec(call, eraseUserAnonymizeTOTPReplacementOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), cascadeGeneration)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return UserAnonymizeTOTPReplacementOutputResult{Status: UserAnonymizeTOTPReplacementOutputStaged}, nil
}

// These fields are retained creation/effect history, never current factor or
// session authority. Native recoverReplacement in mfa/postgres uses the same
// replacement/proof/recovery lineage after confirmation, expiry or revocation.
type totpReplacementOutputOrigin struct {
	factor                                         string
	predecessor, replacesVersion                   *string
	before, after, beforeAuthority, afterAuthority *string
	action                                         *int16
	lineage                                        bool
}

func totpReplacementOutputOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: totpReplacementOutputPurpose, SchemaID: "mfa-factor-update", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func validateTOTPReplacementOutputOrigin(scope UserAnonymizeCascadeScope, original identity.CommandID, origin totpReplacementOutputOrigin, observed commandObservation) error {
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil || observed.retired || operation == nil || *operation != totpReplacementOutputOperation() ||
		binding.TenantID != scope.TenantID || binding.UserID != scope.UserID || binding.CommandID != original || binding.RecordID != string(scope.UserID) ||
		binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(scope.UserID) ||
		observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.preparationProfile == nil || *observed.preparationProfile != 4 || len(observed.fingerprint) != 32 ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return identity.ConflictError{}
	}
	if !origin.lineage || origin.action == nil || *origin.action != 3 || origin.predecessor == nil || *origin.predecessor == origin.factor ||
		origin.replacesVersion == nil || origin.before == nil || origin.after == nil || *origin.replacesVersion != *origin.after ||
		origin.beforeAuthority == nil || origin.afterAuthority == nil || *origin.beforeAuthority != *origin.afterAuthority {
		return identity.ConflictError{}
	}
	authority, err := strconv.ParseUint(*origin.beforeAuthority, 10, 64)
	if err != nil || authority == 0 || authority == math.MaxUint64 || *origin.beforeAuthority != strconv.FormatUint(authority, 10) {
		return identity.ConflictError{}
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	owner := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if err != nil || plan.Feature == nil || plan.Feature.Contributor != owner || plan.Feature.Operation != *operation || plan.SubjectType != "user" ||
		plan.CommandCounters == nil || plan.Lifecycle == nil || plan.Lifecycle.EventType != "factor.updated.v1" ||
		plan.Lifecycle.BeforeVersion == 0 || plan.Lifecycle.BeforeVersion == math.MaxUint64 || plan.Lifecycle.AfterVersion != plan.Lifecycle.BeforeVersion+1 ||
		*origin.before != strconv.FormatUint(plan.Lifecycle.BeforeVersion, 10) || *origin.after != strconv.FormatUint(plan.Lifecycle.AfterVersion, 10) ||
		plan.Capability != nil || plan.OTP != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.MFACompletion != nil || plan.MFAContinuation != nil || plan.CapabilityIssuance != nil ||
		len(plan.Audits) != 1 || !plan.Audits[0].Required || plan.Audits[0].RequiredRecordCount != 1 || plan.Audits[0].EventType != totpReplacementOutputPurpose || plan.Audits[0].RetentionClass != "protected" ||
		!bytes.Equal(observed.plan, observed.declaration) {
		return identity.ConflictError{}
	}
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID,
		ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID}
	receipt, err := commandReceipt(query, observed, nil)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != *operation ||
		receipt.Feature.BeforeVersion != plan.Lifecycle.BeforeVersion || receipt.Feature.AfterVersion != plan.Lifecycle.AfterVersion {
		return identity.ConflictError{}
	}
	return nil
}

const lockUserAnonymizeTOTPReplacementOutputSQL = `SELECT n.factor_id,n.replaces_factor_id,n.replaces_version::text,
 e.before_version::text,e.after_version::text,e.before_authority::text,e.after_authority::text,e.action,COALESCE(e.lineage,false),
 c.state,c.terminal_class,c.preparation_ciphertext IS NOT NULL,c.preparation_profile,
 c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.totp_replacement_output_erased_cascade_id,c.totp_replacement_output_erased_generation::text,
 k.safe_fields,k.fingerprint,k.fingerprint_key_version,k.retired,c.command_plan,c.preparation_declaration,c.result_version,c.result,
 c.lease_until,clock_timestamp(),c.generation::text
 FROM identity_mfa.totp_factors n
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(n.tenant_id,n.created_purpose,n.created_command_id)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 LEFT JOIN LATERAL (SELECT h.before_version,h.after_version,h.before_authority,h.after_authority,h.action,
  s.code_count BETWEEN 1 AND 64 AND s.code_count=(SELECT count(*) FROM identity_mfa.recovery_codes q
   WHERE q.tenant_id=s.tenant_id AND q.set_id=s.set_id) AS lineage
  FROM identity_mfa.factor_update_effects h
  JOIN identity_mfa.factor_verifications v ON v.tenant_id=h.tenant_id AND v.user_id=h.user_id AND v.proof_id=h.proof_id
   AND v.used_command_id=h.command_id AND v.used_purpose=h.purpose
  JOIN identity_mfa.recovery_sets s ON (s.tenant_id,s.created_purpose,s.created_command_id)=(n.tenant_id,n.created_purpose,n.created_command_id)
   AND s.user_id=n.user_id AND s.set_id=n.factor_id AND s.factor_id=n.factor_id
  WHERE h.tenant_id=n.tenant_id AND h.user_id=n.user_id AND h.command_id=n.created_command_id AND h.purpose=n.created_purpose
   AND h.replacement_factor_id=n.factor_id AND h.factor_id=n.replaces_factor_id
  FOR SHARE OF h,v,s) e ON true
 WHERE n.tenant_id=$1 AND n.created_purpose='` + totpReplacementOutputPurpose + `' AND n.created_command_id=$2 AND n.user_id=$3
 FOR UPDATE OF c FOR SHARE OF n`

const eraseUserAnonymizeTOTPReplacementOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 totp_replacement_output_erased_cascade_id=$3,totp_replacement_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + totpReplacementOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND totp_replacement_output_erased_cascade_id IS NULL`

// Missing optional columns fail closed without aborting legacy replay readers.
const readErasedTOTPReplacementOutputSQL = `SELECT to_jsonb(c)->>'totp_replacement_output_erased_cascade_id',
 to_jsonb(c)->>'totp_replacement_output_erased_generation'
 FROM identity.commands c WHERE tenant_id=$1 AND purpose='` + totpReplacementOutputPurpose + `' AND command_id=$2`
