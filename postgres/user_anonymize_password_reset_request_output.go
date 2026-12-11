package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const passwordResetRequestOutputPurpose = "identity.password.reset-request"

// UserAnonymizePasswordResetRequestOutputSelection supplies the trusted
// password preparation consumer contract frozen by admission.
type UserAnonymizePasswordResetRequestOutputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizePasswordResetRequestOutputStatus describes one original
// generated preparation, not the delivery or account outcome.
type UserAnonymizePasswordResetRequestOutputStatus uint8

const (
	// UserAnonymizePasswordResetRequestOutputStaged means the exact
	// disposition was staged or the identical disposition already exists.
	UserAnonymizePasswordResetRequestOutputStaged = UserAnonymizePasswordResetRequestOutputStatus(UserAnonymizePasswordResetCompletionOutputStaged)
	// UserAnonymizePasswordResetRequestOutputAbsent means the native
	// reset grant does not bind this command to the admitted subject, or that
	// the bound command did not generate preparation.
	UserAnonymizePasswordResetRequestOutputAbsent = UserAnonymizePasswordResetRequestOutputStatus(UserAnonymizePasswordResetCompletionOutputAbsent)
	// UserAnonymizePasswordResetRequestOutputHeld means the current hold
	// prevented inspection or mutation of the original preparation.
	UserAnonymizePasswordResetRequestOutputHeld = UserAnonymizePasswordResetRequestOutputStatus(UserAnonymizePasswordResetCompletionOutputHeld)
)

// UserAnonymizePasswordResetRequestOutputResult is provisional until the
// borrowing transaction commits. It never acknowledges lifecycle completion.
type UserAnonymizePasswordResetRequestOutputResult struct {
	Status UserAnonymizePasswordResetRequestOutputStatus
}

// StageUserAnonymizePasswordResetRequestOutputErasure erases the generated
// copy in one committed email reset request. Native reset-grant provenance
// establishes the admitted recipient; actor and anonymous-flow labels do not.
// The original plan, result, preparation start, delivery and grant stay with
// their existing owners. Install the selected output and Capability histories
// first. Supply a bounded primary transaction, keep locks until commit, roll
// back on error, and retry the exact scope and original command after an
// uncertain commit.
func StageUserAnonymizePasswordResetRequestOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizePasswordResetRequestOutputSelection) (UserAnonymizePasswordResetRequestOutputResult, error) {
	result, err := stageUserAnonymizeResetCompletionOutputErasure(ctx, tx, scope, original,
		UserAnonymizePasswordResetCompletionOutputSelection(selection), resetCompletionOutputDisposition{
			invalidField: "user_anonymize_password_reset_request_output",
			lockSQL:      lockUserAnonymizePasswordResetRequestOutputSQL, eraseSQL: eraseUserAnonymizePasswordResetRequestOutputSQL,
			allowRetainedDeclaration: true, validateOriginal: validatePasswordResetRequestOutputOrigin,
		})
	if err != nil {
		return UserAnonymizePasswordResetRequestOutputResult{}, err
	}
	return UserAnonymizePasswordResetRequestOutputResult{Status: UserAnonymizePasswordResetRequestOutputStatus(result.Status)}, nil
}

// Reconcile the indexed Capability origin with the kernel's immutable final
// plan. In particular, another account's grant cannot substitute its subject
// for the recipient the original native admission selected.
func validatePasswordResetRequestOutputOrigin(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, command identity.CommandID, key []byte) error {
	var safe, fingerprint, encoded []byte
	defer func() { clear(safe); clear(fingerprint); clear(encoded) }()
	if err := tx.QueryRow(ctx, readPasswordResetRequestOutputOriginSQL, string(scope.TenantID), key).Scan(&safe, &fingerprint, &encoded); err != nil {
		return readFailure(ctx, err)
	}
	binding, operation, err := decodeObservedScope(safe)
	if err != nil || operation == nil || !passwordResetRequestOperation(*operation) || len(fingerprint) != 32 ||
		binding.TenantID != scope.TenantID || binding.CommandID != command || binding.UserID != "" ||
		binding.ActorKind != authorization.SubjectServiceAccount || binding.AnonymousFlowID == "" {
		return identity.ConflictError{}
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(fingerprint), encoded)
	if err != nil || plan.Feature == nil || plan.Feature.Operation != *operation || plan.CapabilityIssuance == nil ||
		plan.CapabilityIssuance.ResetRecipientUserID != scope.UserID || !validResetRecipientIssuance(binding, plan) {
		return identity.ConflictError{}
	}
	return nil
}

const readPasswordResetRequestOutputOriginSQL = `SELECT c.safe_fields,c.fingerprint,j.command_plan
 FROM identity.identity_command_id_claims c JOIN identity.commands j USING(command_id,tenant_id,purpose)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='` + passwordResetRequestOutputPurpose + `'
 AND NOT c.retired AND j.state='committed' AND j.terminal_class='committed' AND j.command_plan IS NOT NULL`

// The bounded grant lookup leads with tenant, subject and exact origin. The
// selected database migration must independently enforce the same custody.
const lockUserAnonymizePasswordResetRequestOutputSQL = `SELECT
 COALESCE(c.state='committed' AND c.terminal_class='committed',false), c.preparation_ciphertext IS NOT NULL,
 c.command_plan IS NOT NULL,c.preparation_profile,c.preparation_started_generation::text,c.preparation_ciphertext_generation::text,
 c.password_reset_request_output_erased_cascade_id,c.password_reset_request_output_erased_generation::text
 FROM identity.commands c
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='` + passwordResetRequestOutputPurpose + `'
 AND EXISTS (SELECT 1 FROM public.capability_identity_one_use g WHERE g.tenant_id=$1 AND g.subject_id=$3
  AND g.purpose='identity.password.reset-complete' AND g.origin_command_id=translate(rtrim(encode($2,'base64'),'='),'+/','-_'))
 FOR UPDATE OF c`

const eraseUserAnonymizePasswordResetRequestOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 password_reset_request_output_erased_cascade_id=$3,password_reset_request_output_erased_generation=$4::text::numeric
 WHERE tenant_id=$1 AND purpose='` + passwordResetRequestOutputPurpose + `' AND command_id=$2 AND state='committed'
 AND preparation_ciphertext IS NOT NULL AND password_reset_request_output_erased_cascade_id IS NULL`

const readErasedPasswordResetRequestOutputSQL = `SELECT password_reset_request_output_erased_cascade_id,password_reset_request_output_erased_generation::text
 FROM identity.commands WHERE tenant_id=$1 AND purpose='` + passwordResetRequestOutputPurpose + `' AND command_id=$2`
