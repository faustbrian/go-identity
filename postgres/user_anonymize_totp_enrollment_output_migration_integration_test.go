//go:build integration

package postgres

import (
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeTOTPEnrollmentOutputMigrationPreservesNamedExceptions(t *testing.T) {
	ctx, pool, scope, command, _ := totpEnrollmentOutputDatabase(t)
	// These are only the indexed native issuance shapes needed to select the
	// preceding reset histories; no grant or reset operation is introduced.
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.capability_identity_one_use(
 tenant_id text COLLATE "C",subject_id text COLLATE "C",origin_command_id text COLLATE "C",purpose text COLLATE "C");
CREATE INDEX capability_password_reset_delivery_origins ON public.capability_identity_one_use(tenant_id,subject_id,origin_command_id)
 WHERE purpose='identity.password.reset-complete' AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL;
CREATE INDEX capability_identity_one_use_phone_password_reset_origin_idx ON public.capability_identity_one_use(tenant_id,subject_id,origin_command_id)
 WHERE purpose='identity.phone.password-reset-complete' AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL;`); err != nil {
		t.Fatal(err)
	}
	for _, source := range []migrations.Source{
		UserAnonymizeSignupOutputMigrationSource{Version: 20, ValidationVersion: 21},
		UserAnonymizePasswordChangeOutputMigrationSource{Version: 22, ValidationVersion: 23},
		UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 24, ValidationVersion: 25},
		UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 26, ValidationVersion: 27},
		UserAnonymizePasswordResetRequestOutputMigrationSource{Version: 28, ValidationVersion: 29},
		UserAnonymizePhoneResetRequestOutputMigrationSource{Version: 30, ValidationVersion: 31},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install preceding selected output history", step.Name(), err)
			}
		}
	}
	definition := func() string {
		t.Helper()
		var value string
		if err := pool.Raw().QueryRow(ctx, `SELECT pg_get_triggerdef(oid) FROM pg_trigger
 WHERE tgrelid='identity.commands'::regclass AND tgname='identity_command_preparation_immutable'`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	predicate := func(value string) string {
		t.Helper()
		at, end := strings.Index(value, " WHEN ("), strings.LastIndex(value, ") EXECUTE FUNCTION ")
		if at < 0 || end <= at {
			t.Fatal("selected preparation guard lost its predicate")
		}
		return value[at+7 : end]
	}
	old := predicate(definition())
	history, err := (UserAnonymizeTOTPEnrollmentOutputMigrationSource{Version: 32, ValidationVersion: 33}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("append TOTP output history over selected prior exceptions", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	current := predicate(definition())
	for _, test := range []struct {
		purpose, marker string
		before, after   bool
	}{
		{signupOutputPurpose, "signup_output", false, false},
		{passwordChangeOutputPurpose, "password_change_output", false, false},
		{passwordResetCompletionOutputPurpose, "password_reset_output", false, false},
		{phoneResetCompletionOutputPurpose, "password_reset_output", false, false},
		{passwordResetRequestOutputPurpose, "password_reset_request_output", false, false},
		{phoneResetRequestOutputPurpose, "phone_reset_request_output", false, false},
		{totpEnrollmentOutputPurpose, "totp_enrollment_output", true, false},
		{totpEnrollmentOutputPurpose, "", true, true},
		{"identity.unrelated", "totp_enrollment_output", true, true},
	} {
		var before, after bool
		if err := pool.Raw().QueryRow(ctx, `SELECT (`+old+`),(`+current+`)
 FROM jsonb_populate_record(NULL::identity.commands,jsonb_build_object('purpose',$1::text)) AS old
 CROSS JOIN jsonb_populate_record(NULL::identity.commands,jsonb_build_object('purpose',$1::text)
 || CASE WHEN $2::text='' THEN '{}'::jsonb ELSE jsonb_build_object(
 $2::text||'_erased_cascade_id','000000000000000000001A',$2::text||'_erased_generation',1) END) AS new`, test.purpose, test.marker).Scan(&before, &after); err != nil || before != test.before || after != test.after {
			t.Fatal("an independently selected preparation exception changed", test.purpose, before, after, err)
		}
	}
	spec, _ := command.Feature()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	got, err := StageUserAnonymizeTOTPEnrollmentOutputErasure(ctx, tx, scope, spec.Binding.CommandID, UserAnonymizeTOTPEnrollmentOutputSelection{Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7})
	if err != nil || got.Status != UserAnonymizeTOTPEnrollmentOutputStaged {
		t.Fatal("preserved prior exceptions prevent exact TOTP output disposal", got, err)
	}
}
