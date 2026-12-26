package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const emailOTPResetCompletionOutputPurpose = "identity.otp.password-reset"

// StageUserAnonymizeEmailOTPResetRequestOutputErasure selects only the original
// native email-code reset request, authenticated by its exact schema, password
// owner and retained hidden-capability recipient. It reuses the existing reset
// request marker and erasure engine; ordinary OTP sends are not candidates.
// Install UserAnonymizeEmailOTPResetOutputMigrationSource first. The caller owns
// a finite primary transaction, retains admission locks until commit and rolls
// back on every error. Retry the identical scope/command after uncertainty.
// Input, receipt, code, grant, delivery and lifecycle progress are unchanged.
func StageUserAnonymizeEmailOTPResetRequestOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizePasswordResetRequestOutputSelection) (UserAnonymizePasswordResetRequestOutputResult, error) {
	result, err := stageUserAnonymizeResetCompletionOutputErasure(ctx, tx, scope, original,
		UserAnonymizePasswordResetCompletionOutputSelection(selection), resetCompletionOutputDisposition{
			invalidField: "user_anonymize_email_otp_reset_request_output",
			lockSQL:      lockUserAnonymizeEmailOTPResetRequestOutputSQL, eraseSQL: eraseUserAnonymizeEmailOTPResetRequestOutputSQL,
			validateOriginal: validateEmailOTPResetRequestOutputOrigin,
		})
	if err != nil {
		return UserAnonymizePasswordResetRequestOutputResult{}, err
	}
	return UserAnonymizePasswordResetRequestOutputResult{Status: UserAnonymizePasswordResetRequestOutputStatus(result.Status)}, nil
}

// StageUserAnonymizeEmailOTPResetCompletionOutputErasure selects only generated
// output backed by the admitted user's native email-code password replacement.
// It uses the existing completion marker, admission and exact-retry protocol.
// Install UserAnonymizeEmailOTPResetOutputMigrationSource before selection.
// The same caller-owned bounded transaction and rollback contract applies as
// for request erasure. No password, session, capability or OTP state is changed.
func StageUserAnonymizeEmailOTPResetCompletionOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizePasswordResetCompletionOutputSelection) (UserAnonymizePasswordResetCompletionOutputResult, error) {
	return stageUserAnonymizeResetCompletionOutputErasure(ctx, tx, scope, original, selection, resetCompletionOutputDisposition{
		invalidField: "user_anonymize_email_otp_reset_completion_output",
		lockSQL:      lockUserAnonymizeEmailOTPResetCompletionOutputSQL, eraseSQL: eraseUserAnonymizeEmailOTPResetCompletionOutputSQL,
		// A completion prepared under RetainResetCompletionDeclarations keeps
		// profile 4; UserAnonymizeResetCompletionDeclarationMigrationSource
		// admits its erasure.
		allowRetainedDeclaration: true,
	})
}

func validateEmailOTPResetRequestOutputOrigin(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, key []byte) error {
	var safe, fingerprint, encoded []byte
	defer func() { clear(safe); clear(fingerprint); clear(encoded) }()
	if err := tx.QueryRow(ctx, readEmailOTPResetRequestOutputOriginSQL, string(scope.TenantID), key).Scan(&safe, &fingerprint, &encoded); err != nil {
		return readFailure(ctx, err)
	}
	binding, operation, err := decodeObservedScope(safe)
	if err != nil || operation == nil || *operation != identity.OTPPasswordResetRequestOperation() || len(fingerprint) != 32 || binding.TenantID != scope.TenantID || binding.CommandID != original || binding.UserID != "" || binding.ActorKind != authorization.SubjectServiceAccount || binding.AnonymousFlowID == "" {
		return identity.ConflictError{}
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(fingerprint), encoded)
	if err != nil || plan.Feature == nil || plan.Feature.Operation != *operation || plan.Feature.Contributor != (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) || plan.CapabilityIssuance == nil || plan.CapabilityIssuance.ResetRecipientUserID != scope.UserID || !validResetRecipientIssuance(binding, plan) {
		return identity.ConflictError{}
	}
	return nil
}

const readEmailOTPResetRequestOutputOriginSQL = `SELECT c.safe_fields,c.fingerprint,j.command_plan
 FROM identity.identity_command_id_claims c JOIN identity.commands j USING(command_id,tenant_id,purpose)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.otp.send'
 AND NOT c.retired AND j.state='committed' AND j.terminal_class='committed' AND j.command_plan IS NOT NULL`

const lockUserAnonymizeEmailOTPResetRequestOutputSQL = `SELECT
 COALESCE(c.state='committed' AND c.terminal_class='committed',false),c.preparation_ciphertext IS NOT NULL,
 c.command_plan IS NOT NULL,c.preparation_profile,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.password_reset_request_output_erased_cascade_id,c.password_reset_request_output_erased_generation::text
 FROM identity.commands c
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.otp.send'
 AND EXISTS (SELECT 1 FROM public.capability_identity_one_use g WHERE g.tenant_id=$1 AND g.subject_id=$3
  AND g.purpose='identity.otp.password-reset' AND g.subject_id IS NOT NULL AND g.origin_command_id IS NOT NULL
  AND g.origin_command_id=translate(rtrim(encode($2,'base64'),'='),'+/','-_'))
 FOR UPDATE OF c`

const eraseUserAnonymizeEmailOTPResetRequestOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 password_reset_request_output_erased_cascade_id=$3,password_reset_request_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='identity.otp.send' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND password_reset_request_output_erased_cascade_id IS NULL`

const lockUserAnonymizeEmailOTPResetCompletionOutputSQL = lockResetCompletionOutputPrefixSQL + emailOTPResetCompletionOutputPurpose + lockResetCompletionOutputSuffixSQL
const eraseUserAnonymizeEmailOTPResetCompletionOutputSQL = eraseResetCompletionOutputPrefixSQL + emailOTPResetCompletionOutputPurpose + eraseResetCompletionOutputSuffixSQL
