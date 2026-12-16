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

const trustedDeviceRevokeOutputPurpose = "identity.mfa.trusted-device-revoke"

// UserAnonymizeTrustedDeviceRevokeOutputSelection pins the original MFA consumer
// contract and retention policy frozen at anonymization admission.
type UserAnonymizeTrustedDeviceRevokeOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeTrustedDeviceRevokeOutputStatus describes only the original encrypted
// preparation output, not the proof record, factor or full MFA consumer.
type UserAnonymizeTrustedDeviceRevokeOutputStatus uint8

const (
	// UserAnonymizeTrustedDeviceRevokeOutputStaged means this transaction removed the
	// original envelope or observed its same-cascade immutable disposition.
	UserAnonymizeTrustedDeviceRevokeOutputStaged UserAnonymizeTrustedDeviceRevokeOutputStatus = iota + 1
	// UserAnonymizeTrustedDeviceRevokeOutputAbsent means no retained native origin
	// matches this subject and original command. It is not completion proof.
	UserAnonymizeTrustedDeviceRevokeOutputAbsent
	// UserAnonymizeTrustedDeviceRevokeOutputHeld means the current hold prevented inspection.
	UserAnonymizeTrustedDeviceRevokeOutputHeld
)

// UserAnonymizeTrustedDeviceRevokeOutputResult is provisional until the caller commits.
type UserAnonymizeTrustedDeviceRevokeOutputResult struct {
	Status UserAnonymizeTrustedDeviceRevokeOutputStatus
}

// StageUserAnonymizeTrustedDeviceRevokeOutputErasure disposes only the copied
// primary snapshot and signed proof inside one committed revoke preparation.
// Native proof-use and revocation tombstones, original claim, plan and receipt
// remain unchanged. This neither revokes devices nor acknowledges all MFA.
// Install and validate the disposition schema and upgrade replay readers first.
// The caller owns a bounded primary transaction, must roll back on every error,
// and retries unknown commit outcomes with the same scope and original command.
// No output or signed proof is read, decrypted, returned or regenerated.
func StageUserAnonymizeTrustedDeviceRevokeOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID,
	selection UserAnonymizeTrustedDeviceRevokeOutputSelection) (UserAnonymizeTrustedDeviceRevokeOutputResult, error) {
	var zero UserAnonymizeTrustedDeviceRevokeOutputResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_trusted_device_revoke_output"}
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
		return UserAnonymizeTrustedDeviceRevokeOutputResult{Status: UserAnonymizeTrustedDeviceRevokeOutputHeld}, nil
	}

	var currentGeneration, authorityAfter string
	var count int64
	var nativeProof bool
	var output bool
	var started, provenance, erasedCascade, erasedGeneration *string
	observed := commandObservation{tenant: string(scope.TenantID), purpose: trustedDeviceRevokeOutputPurpose}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.declaration)
		clear(observed.result)
	}()
	err = tx.QueryRow(call, lockUserAnonymizeTrustedDeviceRevokeOutputSQL, string(scope.TenantID), key, string(scope.UserID)).Scan(
		&count, &authorityAfter, &nativeProof, &currentGeneration, &output, &started, &provenance, &erasedCascade, &erasedGeneration,
		&observed.state, &observed.class, &observed.preparationProfile, &observed.scope, &observed.fingerprint, &observed.fingerprintKeyVersion,
		&observed.retired, &observed.plan, &observed.declaration, &observed.resultVersion, &observed.result, &observed.until, &observed.now,
	)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizeTrustedDeviceRevokeOutputResult{Status: UserAnonymizeTrustedDeviceRevokeOutputAbsent}, nil
	}
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if err := validateTrustedDeviceRevokeOutputOrigin(scope, original, count, authorityAfter, nativeProof, observed); err != nil {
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

	staged := UserAnonymizeTrustedDeviceRevokeOutputResult{Status: UserAnonymizeTrustedDeviceRevokeOutputStaged}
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
	tag, err := tx.Exec(call, eraseUserAnonymizeTrustedDeviceRevokeOutputSQL, string(scope.TenantID), key, string(scope.CascadeID), generation)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return staged, nil
}

func trustedDeviceRevokeOutputOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: anonymizeFactorOwner, OperationID: trustedDeviceRevokeOutputPurpose,
		SchemaID: "mfa-trusted-device-revoke", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func validateTrustedDeviceRevokeOutputOrigin(scope UserAnonymizeCascadeScope, original identity.CommandID, count int64, after string, nativeProof bool, observed commandObservation) error {
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil || observed.retired || operation == nil || *operation != trustedDeviceRevokeOutputOperation() ||
		binding.TenantID != scope.TenantID || binding.UserID != scope.UserID || binding.CommandID != original ||
		binding.RecordID != string(scope.UserID) || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(scope.UserID) ||
		observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.preparationProfile == nil || *observed.preparationProfile != 4 || len(observed.fingerprint) != 32 ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 || !nativeProof || count < 1 || count > 100 {
		return identity.ConflictError{}
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	owner := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if err != nil || plan.Feature == nil || plan.Feature.Contributor != owner || plan.Feature.Operation != *operation || plan.SubjectType != "user" ||
		plan.CommandCounters == nil || plan.Lifecycle == nil || plan.Lifecycle.EventType != "trusted_device.revoked.v1" ||
		plan.Lifecycle.BeforeVersion == math.MaxUint64 || plan.Lifecycle.AfterVersion != plan.Lifecycle.BeforeVersion+1 ||
		after != strconv.FormatUint(plan.Lifecycle.AfterVersion, 10) ||
		plan.Capability != nil || plan.OTP != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.MFACompletion != nil ||
		plan.MFAContinuation != nil || plan.CapabilityIssuance != nil ||
		len(plan.Audits) != 1 || !plan.Audits[0].Required || plan.Audits[0].EventType != trustedDeviceRevokeOutputPurpose ||
		plan.Audits[0].RequiredRecordCount != 1 || plan.Audits[0].RetentionClass != "protected" || !bytes.Equal(observed.plan, observed.declaration) {
		return identity.ConflictError{}
	}
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID,
		ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID}
	receipt, err := commandReceipt(query, observed, nil)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != *operation ||
		receipt.Feature.BeforeVersion != plan.Lifecycle.BeforeVersion || receipt.Feature.AfterVersion != plan.Lifecycle.AfterVersion {
		return identity.ConflictError{}
	}
	return nil
}

// Select immutable original use/tombstone lineage, never the current device
// pointer or revocation authority. Native revoke permits 1..100 tombstones;
// 101 and two consumed proofs are bounded ambiguity witnesses, not truncation.
const lockUserAnonymizeTrustedDeviceRevokeOutputSQL = `SELECT d.count,COALESCE(d.after,''),
 COALESCE(v.owned AND d.minimum=d.maximum,false),c.generation::text,c.preparation_ciphertext IS NOT NULL,
 c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.trusted_device_revoke_output_erased_cascade_id,c.trusted_device_revoke_output_erased_generation::text,
 c.state,c.terminal_class,c.preparation_profile,k.safe_fields,k.fingerprint,k.fingerprint_key_version,k.retired,
 c.command_plan,c.preparation_declaration,c.result_version,c.result,c.lease_until,clock_timestamp()
 FROM identity.commands c
 JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 CROSS JOIN LATERAL (SELECT count(*)=1 AND bool_and(proved) AS owned FROM (
  SELECT p.used_at IS NOT NULL AND p.enrollment_version>=1 AND p.factor_authority_version>=1 AS proved
  FROM identity_mfa.factor_verifications p
  WHERE p.tenant_id=c.tenant_id AND p.user_id=$3 AND p.used_command_id=c.command_id
   AND p.used_purpose='` + trustedDeviceRevokeOutputPurpose + `'
  ORDER BY p.proof_id LIMIT 2 FOR SHARE OF p) proof) v
 CROSS JOIN LATERAL (SELECT count(*) AS count,min(revocation_authority_version)::text AS after,
  min(revocation_authority_version) AS minimum,max(revocation_authority_version) AS maximum FROM (
  SELECT revocation_authority_version FROM identity_mfa.trusted_devices t
  WHERE t.tenant_id=c.tenant_id AND t.user_id=$3 AND t.revoked_command_id=c.command_id
   AND t.revoked_purpose=c.purpose AND t.state='revoked'
  ORDER BY t.device_id LIMIT 101 FOR SHARE OF t) tombstone) d
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='` + trustedDeviceRevokeOutputPurpose + `'
 FOR UPDATE OF c`

const eraseUserAnonymizeTrustedDeviceRevokeOutputSQL = `UPDATE identity.commands
 SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 trusted_device_revoke_output_erased_cascade_id=$3,trusted_device_revoke_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + trustedDeviceRevokeOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND trusted_device_revoke_output_erased_cascade_id IS NULL`

// Optional-schema probing keeps older terminal readers transaction-safe.
const readErasedTrustedDeviceRevokeOutputSQL = `SELECT to_jsonb(c)->>'trusted_device_revoke_output_erased_cascade_id',
 to_jsonb(c)->>'trusted_device_revoke_output_erased_generation'
 FROM identity.commands c WHERE tenant_id=$1 AND purpose='` + trustedDeviceRevokeOutputPurpose + `' AND command_id=$2`
