package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeEmailOTPResetOutputMigrationSource extends only existing reset
// output markers to selected email-code request/completion custody. Install
// after validated ordinary request/completion output histories and every
// selected preparation-guard suffix, plus Capability's selected origin index.
// Existing migration bytes, rows and optional preparation predicates remain
// unchanged. Expansion uses a two-second lock bound; validation is separate.
// Apply both before enabling selected cleanup, and retain the compatible schema
// on code rollback. There is no backfill, destructive downgrade or execution
// activation. Version and ValidationVersion must be unused ascending versions.
type UserAnonymizeEmailOTPResetOutputMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies forward-only expansion/validation without accessing a service.
func (s UserAnonymizeEmailOTPResetOutputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_email_otp_reset_output_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql, err := emailOTPResetOutputExpansion()
	if err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_email_otp_reset_output_disposition", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_email_otp_reset_output_disposition_validate", migrations.TransactionModeDefault, `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_password_reset_request_output_disposition_shape;
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_password_reset_output_disposition_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

func emailOTPResetOutputExpansion() (string, error) {
	// Retain the original whole-row, admission and grant-origin guard. Only
	// its exact purpose/profile conjunction and corresponding grant widen.
	start := strings.Index(passwordResetRequestOutputDispositionSQL, "CREATE FUNCTION identity.guard_password_reset_request_output_disposition()")
	end := strings.Index(passwordResetRequestOutputDispositionSQL, "\nCREATE TRIGGER identity_password_reset_request_output_disposition_insert")
	if start < 0 || end <= start {
		return "", identity.UnavailableError{}
	}
	request := passwordResetRequestOutputDispositionSQL[start:end]
	const oldRequest = "IF (OLD.purpose='identity.password.reset-request' AND OLD.state='committed' AND OLD.terminal_class='committed'\n  AND OLD.preparation_profile IN (2,4)"
	const selectedRequest = "IF (OLD.purpose='identity.otp.send' AND OLD.state='committed' AND OLD.terminal_class='committed'\n  AND OLD.preparation_profile=2"
	const oldGrant = "AND c.purpose='identity.password.reset-complete'"
	const selectedGrant = "AND c.purpose='identity.otp.password-reset'"
	if strings.Count(request, oldRequest) != 1 || strings.Count(request, oldGrant) != 1 {
		return "", identity.UnavailableError{}
	}
	header, body, found := strings.Cut(request, "BEGIN\n")
	body, terminated := strings.CutSuffix(body, "END;\n$$;\n")
	if !found || !terminated {
		return "", identity.UnavailableError{}
	}
	selected := strings.Replace(body, oldRequest, selectedRequest, 1)
	selected = strings.Replace(selected, oldGrant, selectedGrant, 1)
	// Keep each grant purpose literal, including under PL/pgSQL generic-plan
	// reuse, so each branch retains its exact owner partial-index predicate.
	request = strings.Replace(header, "CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1) + "BEGIN\n IF TG_OP='UPDATE' AND OLD.purpose='identity.otp.send' THEN\n" + selected + " ELSE\n" + body + " END IF;\nEND;\n$$;\n"
	// The installed immutable preparation predicate may contain other selected
	// output policies. Preserve it exactly through the existing additive suffix.
	preparation := strings.ReplaceAll(phoneResetRequestOutputPreparationTriggerSQL, "public.capability_identity_one_use_phone_password_reset_origin_idx", "public.capability_email_otp_reset_origins")
	const oldException = "OLD.purpose=''identity.phone.password-reset-request'' AND OLD.phone_reset_request_output_erased_cascade_id IS NULL\n  AND NEW.phone_reset_request_output_erased_cascade_id IS NOT NULL AND NEW.phone_reset_request_output_erased_generation IS NOT NULL"
	const selectedException = "(OLD.purpose=''identity.otp.send'' AND OLD.password_reset_request_output_erased_cascade_id IS NULL AND NEW.password_reset_request_output_erased_cascade_id IS NOT NULL AND NEW.password_reset_request_output_erased_generation IS NOT NULL) OR (OLD.purpose=''identity.otp.password-reset'' AND OLD.password_reset_output_erased_cascade_id IS NULL AND NEW.password_reset_output_erased_cascade_id IS NOT NULL AND NEW.password_reset_output_erased_generation IS NOT NULL)"
	if strings.Count(preparation, oldException) != 1 {
		return "", identity.UnavailableError{}
	}
	preparation = strings.Replace(preparation, oldException, selectedException, 1)
	preparation = strings.Replace(preparation, "native phone reset origin index must be installed", "native selected email-code reset origin index must be installed", 1)
	preparation = strings.ReplaceAll(preparation, "$identity_phone_reset_request_output$", "$identity_email_otp_reset_output$")
	const completionPurposes = " IN ('identity.password.reset-complete','identity.phone.password-reset-complete','identity.otp.password-reset')"
	completion := "CREATE OR REPLACE FUNCTION" + resetCompletionOutputGuardBeforePurposeSQL + "OLD.purpose" + completionPurposes + resetCompletionOutputGuardAfterPurposeSQL
	return "SET LOCAL lock_timeout='2s';\nSET LOCAL search_path=pg_catalog;\n" + preparation + emailOTPResetOutputShapesSQL + request + completion, nil
}

const emailOTPResetOutputShapesSQL = `
ALTER TABLE identity.commands DROP CONSTRAINT identity_password_reset_request_output_disposition_shape,
 ADD CONSTRAINT identity_password_reset_request_output_disposition_shape CHECK (
 num_nonnulls(password_reset_request_output_erased_cascade_id,password_reset_request_output_erased_generation)=0
 OR (num_nonnulls(password_reset_request_output_erased_cascade_id,password_reset_request_output_erased_generation)=2
 AND purpose IN ('identity.password.reset-request','identity.otp.send') AND state IS NOT NULL AND state='committed' AND terminal_class IS NOT NULL AND terminal_class='committed'
 AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND preparation_started_generation IS NOT NULL AND command_plan IS NOT NULL AND preparation_profile IS NOT NULL AND preparation_profile IN (2,4))) NOT VALID;
ALTER TABLE identity.commands DROP CONSTRAINT identity_password_reset_output_disposition_shape,
` + resetCompletionOutputShapeBeforePurposeSQL + `purpose IN ('identity.password.reset-complete','identity.phone.password-reset-complete','identity.otp.password-reset')` + resetCompletionOutputShapeAfterPurposeSQL
