package postgres

import (
	"bytes"
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const phoneResetRequestOutputPurpose = "identity.phone.password-reset-request"

// UserAnonymizePhoneResetRequestOutputSelection supplies the trusted password
// preparation consumer contract and retention revision frozen at admission.
type UserAnonymizePhoneResetRequestOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizePhoneResetRequestOutputStatus describes only the original
// generated output, not SMS delivery, account anonymization or reset completion.
type UserAnonymizePhoneResetRequestOutputStatus uint8

const (
	// UserAnonymizePhoneResetRequestOutputStaged means the exact disposition
	// was staged or its identical committed marker was observed.
	UserAnonymizePhoneResetRequestOutputStaged = UserAnonymizePhoneResetRequestOutputStatus(UserAnonymizePasswordResetCompletionOutputStaged)
	// UserAnonymizePhoneResetRequestOutputAbsent means no original generated
	// output belongs to the exact admitted subject and command.
	UserAnonymizePhoneResetRequestOutputAbsent = UserAnonymizePhoneResetRequestOutputStatus(UserAnonymizePasswordResetCompletionOutputAbsent)
	// UserAnonymizePhoneResetRequestOutputHeld means the current hold prevented
	// original-output inspection and mutation.
	UserAnonymizePhoneResetRequestOutputHeld = UserAnonymizePhoneResetRequestOutputStatus(UserAnonymizePasswordResetCompletionOutputHeld)
)

// UserAnonymizePhoneResetRequestOutputResult is provisional until the borrowing
// transaction commits. It never acknowledges lifecycle completion.
type UserAnonymizePhoneResetRequestOutputResult struct {
	Status UserAnonymizePhoneResetRequestOutputStatus
}

// StageUserAnonymizePhoneResetRequestOutputErasure erases only generated
// ciphertext of one committed keyed phone reset request for its original known
// user. Its immutable claim, final plan, result and retained Capability origin
// must agree; anonymous email-reset recipient selection does not apply.
// Install UserAnonymizePhoneResetRequestOutputMigrationSource and upgrade live
// readers before enabling disposition. The caller owns a bounded primary
// transaction, retains locks through commit, rolls back on error, and retries
// the same scope and original command after an uncertain commit. Original
// receipt, input, delivery, OTP, risk and grant state remain with their owners.
func StageUserAnonymizePhoneResetRequestOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizePhoneResetRequestOutputSelection) (UserAnonymizePhoneResetRequestOutputResult, error) {
	result, err := stageUserAnonymizeResetCompletionOutputErasure(ctx, tx, scope, original,
		UserAnonymizePasswordResetCompletionOutputSelection(selection), resetCompletionOutputDisposition{
			invalidField:     "user_anonymize_phone_reset_request_output",
			lockSQL:          lockUserAnonymizePhoneResetRequestOutputSQL,
			eraseSQL:         eraseUserAnonymizePhoneResetRequestOutputSQL,
			validateOriginal: validatePhoneResetRequestOutputOrigin,
		})
	if err != nil {
		return UserAnonymizePhoneResetRequestOutputResult{}, err
	}
	return UserAnonymizePhoneResetRequestOutputResult{Status: UserAnonymizePhoneResetRequestOutputStatus(result.Status)}, nil
}

func validatePhoneResetRequestOutputOrigin(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, command identity.CommandID, key []byte) error {
	_, err := authenticatePhoneResetRequestOrigin(ctx, tx, scope, command, key)
	return err
}

func authenticatePhoneResetRequestOrigin(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, command identity.CommandID, key []byte) (identity.CommandBinding, error) {
	var zero identity.CommandBinding
	var safe, fingerprint, encoded []byte
	var generation string
	defer func() { clear(safe); clear(fingerprint); clear(encoded) }()
	if err := tx.QueryRow(ctx, readPhoneResetRequestOutputOriginSQL, string(scope.TenantID), key).Scan(&safe, &fingerprint, &encoded, &generation); err != nil {
		return zero, readFailure(ctx, err)
	}
	binding, operation, err := decodeObservedScope(safe)
	if err != nil || operation == nil || !riskInitiationOperation(*operation) || len(fingerprint) != 32 ||
		binding.TenantID != scope.TenantID || binding.CommandID != command || binding.UserID != scope.UserID || binding.AnonymousFlowID != "" {
		return zero, identity.ConflictError{}
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(fingerprint), encoded)
	if err != nil || plan.Feature == nil || plan.Feature.Operation != *operation || !phoneResetRequestPreparation(plan) ||
		!validPhoneResetRequestIssuance(binding, plan) || plan.CapabilityIssuance == nil {
		return zero, identity.ConflictError{}
	}
	// Issuer Apply records final Work generation and original keyed claim
	// fingerprint, not preparation generation (Capability identity/issuer.go).
	// Read the retained origin even on marker replay; status and expiry are not
	// custody and cannot select a different grant or renew original output.
	rows, err := tx.Query(ctx, readPhoneResetRequestOutputGrantSQL, string(scope.TenantID), string(scope.UserID), string(command))
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var capabilityID, originGeneration string
		var originFingerprint []byte
		if err := rows.Scan(&capabilityID, &originFingerprint, &originGeneration); err != nil {
			return zero, readFailure(ctx, err)
		}
		count++
		if count != 1 || capabilityID != plan.CapabilityIssuance.Grants[0].CapabilityID ||
			!bytes.Equal(originFingerprint, fingerprint) || originGeneration != generation {
			return zero, identity.ConflictError{}
		}
	}
	if err := rows.Err(); err != nil {
		return zero, readFailure(ctx, err)
	}
	if count != 1 {
		return zero, identity.ConflictError{}
	}
	return binding, nil
}

const readPhoneResetRequestOutputOriginSQL = `SELECT k.safe_fields,k.fingerprint,c.command_plan,c.generation::text
 FROM identity.identity_command_id_claims k JOIN identity.commands c USING(command_id,tenant_id,purpose)
 WHERE k.tenant_id=$1 AND k.command_id=$2 AND k.purpose='` + phoneResetRequestOutputPurpose + `'
 AND NOT k.retired AND c.state='committed' AND c.terminal_class='committed' AND c.command_plan IS NOT NULL`

const readPhoneResetRequestOutputGrantSQL = `SELECT capability_id,origin_fingerprint,origin_generation::text
 FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2 AND origin_command_id=$3
 AND purpose='identity.phone.password-reset-complete' AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL
 LIMIT 2 FOR SHARE`

const lockUserAnonymizePhoneResetRequestOutputSQL = `SELECT
 COALESCE(c.state='committed' AND c.terminal_class='committed',false),c.preparation_ciphertext IS NOT NULL,
 c.command_plan IS NOT NULL,c.preparation_profile,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.phone_reset_request_output_erased_cascade_id,c.phone_reset_request_output_erased_generation::text
 FROM identity.commands c
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='` + phoneResetRequestOutputPurpose + `'
 AND EXISTS (SELECT 1 FROM public.capability_identity_one_use g WHERE g.tenant_id=$1 AND g.subject_id=$3
  AND g.purpose='identity.phone.password-reset-complete' AND g.subject_id IS NOT NULL AND g.origin_command_id IS NOT NULL
  AND g.origin_command_id=translate(rtrim(encode($2,'base64'),'='),'+/','-_'))
 FOR UPDATE OF c`

const eraseUserAnonymizePhoneResetRequestOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 phone_reset_request_output_erased_cascade_id=$3,phone_reset_request_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + phoneResetRequestOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND phone_reset_request_output_erased_cascade_id IS NULL`
