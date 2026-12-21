package passwordpostgres

import (
	"context"
	"strings"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ListUserAnonymizeEmailOTPResetRequestOrigins explicitly selects retained
// email-code reset capability origins using the existing admitted, bounded
// request-origin reader and native text cursor. Install Capability's optional
// EmailOTPResetOriginIndexMigrations first. Ordinary reset discovery is unchanged
// and requires neither this index nor this opt-in. Results include expired,
// consumed and already-cleaned originals; they are not erasure permission or
// progress. The caller retains the original primary transaction and admission
// locks and must roll back on every error. No output or receipt is read.
func (r *Repository) ListUserAnonymizeEmailOTPResetRequestOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, page UserAnonymizePasswordResetRequestOriginPage) (UserAnonymizePasswordResetRequestOrigins, error) {
	return r.listUserAnonymizePasswordResetRequestOrigins(ctx, tx, scope, selection, page, userAnonymizeEmailOTPResetRequestOriginsSQL, userAnonymizeEmailOTPResetRequestOriginsIndexReadySQL)
}

// ListUserAnonymizeEmailOTPResetCompletionOrigins explicitly selects only
// original email-code reset replacement custody using the existing admitted,
// bounded completion reader and binary cursor. Install
// UserAnonymizeEmailOTPResetCompletionOriginsMigrationSource first. It does not
// reinterpret ordinary progress cursors, erase output, acknowledge a consumer or
// authorize an account transition. The same borrowed-transaction, live admission
// and rollback contract applies as for selected request-origin discovery.
func (r *Repository) ListUserAnonymizeEmailOTPResetCompletionOrigins(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, page UserAnonymizePasswordResetCompletionOriginPage) (UserAnonymizePasswordResetCompletionOrigins, error) {
	return r.listUserAnonymizePasswordResetCompletionOrigins(ctx, tx, scope, selection, page, userAnonymizeEmailOTPResetCompletionOriginsSQL, userAnonymizeEmailOTPResetCompletionOriginsIndexReadySQL)
}

const userAnonymizeEmailOTPResetRequestOriginsSQL = `SELECT origin_command_id
 FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.otp.password-reset'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL AND origin_command_id>$3
 ORDER BY origin_command_id LIMIT $4`

const userAnonymizeEmailOTPResetCompletionOriginsSQL = `SELECT command_id
 FROM identity_password.replacements
 WHERE tenant_id=$1 AND user_id=$2 AND purpose='identity.otp.password-reset' AND command_id>$3::bytea
 ORDER BY command_id LIMIT $4`

// Match the exact existing-owner index shapes and preserve both native cursor
// contracts; no query broadens its partial predicate or scans a shared family.
var userAnonymizeEmailOTPResetRequestOriginsIndexReadySQL = strings.NewReplacer(
	"public.capability_password_reset_delivery_origins", "public.capability_email_otp_reset_origins",
	"identity.password.reset-complete", "identity.otp.password-reset",
).Replace(userAnonymizePasswordResetRequestOriginsIndexReadySQL)

var userAnonymizeEmailOTPResetCompletionOriginsIndexReadySQL = strings.NewReplacer(
	"replacements_user_anonymize_reset_completion_origins", "replacements_user_anonymize_email_otp_reset_origins",
	"identity.password.reset-complete", "identity.otp.password-reset",
).Replace(userAnonymizePasswordResetCompletionOriginsIndexReadySQL)
