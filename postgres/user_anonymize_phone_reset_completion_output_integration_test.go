//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

func proveUserAnonymizePhoneResetCompletionOutput(t *testing.T, ctx context.Context, pool *database.Pool, scope UserAnonymizeCascadeScope, selection UserAnonymizePasswordResetCompletionOutputSelection, phone, email identity.CommandID) {
	t.Helper()
	steps, err := (UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 25, ValidationVersion: 26}).Load(ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal("load the additive phone-reset output history", err)
	}
	for _, step := range steps {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("extend the installed email reset output history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	probeUserAnonymizeResetCompletionOutputPlans(t, ctx, pool, scope, phone, selection, resetCompletionOutputPlanProfile{
		purpose: phoneResetCompletionOutputPurpose, lockSQL: lockUserAnonymizePhoneResetCompletionOutputSQL,
		eraseSQL: eraseUserAnonymizePhoneResetCompletionOutputSQL, fixtureKeyPrefix: 4,
	})
	phoneKey, err := base64.RawURLEncoding.Strict().DecodeString(string(phone))
	if err != nil {
		t.Fatal(err)
	}
	emailKey, err := base64.RawURLEncoding.Strict().DecodeString(string(email))
	if err != nil {
		t.Fatal(err)
	}
	type phoneCustody struct {
		retained, sibling string
		present, marker   bool
	}
	observe := func() phoneCustody {
		t.Helper()
		var value phoneCustody
		err := pool.Raw().QueryRow(ctx, `SELECT
 encode(sha256(convert_to(jsonb_build_array(
 to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','password_reset_output_erased_cascade_id','password_reset_output_erased_generation'],
 to_jsonb(r), (SELECT to_jsonb(u) FROM identity.users u WHERE u.tenant_id=r.tenant_id AND u.user_id=r.user_id),
 (SELECT to_jsonb(a) FROM identity.user_anonymize_cascades a WHERE a.tenant_id=r.tenant_id AND a.cascade_id=$4)
 )::text,'UTF8')),'hex'),
 (SELECT encode(sha256(convert_to(to_jsonb(other)::text,'UTF8')),'hex') FROM identity.commands other WHERE other.tenant_id=$1 AND other.command_id=$3),
 c.preparation_ciphertext IS NOT NULL AND c.preparation_ciphertext_generation=c.preparation_started_generation,
 COALESCE(c.password_reset_output_erased_cascade_id=$4 AND c.password_reset_output_erased_generation=1
 AND c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL,false)
 FROM identity.commands c JOIN identity_password.replacements r USING (tenant_id,purpose,command_id)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.phone.password-reset-complete'`,
			string(scope.TenantID), phoneKey, emailKey, string(scope.CascadeID)).Scan(&value.retained, &value.sibling, &value.present, &value.marker)
		if err != nil || value.retained == "" || value.sibling == "" {
			t.Fatal("observe original phone and email reset custody", err)
		}
		return value
	}
	before := observe()
	if !before.present || before.marker {
		t.Fatal("phone reset must begin with its original generated output")
	}

	stage := func(command identity.CommandID, want UserAnonymizePasswordResetCompletionOutputStatus, changeHold, commit bool) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		if changeHold {
			if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
				t.Fatal(err)
			}
		}
		got, err := StageUserAnonymizePhoneResetCompletionOutputErasure(ctx, tx, scope, command, selection)
		if err != nil || got.Status != want {
			t.Fatalf("phone reset disposal status %d, want %d: %v", got.Status, want, err)
		}
		if commit {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	stage(phone, UserAnonymizePasswordResetCompletionOutputHeld, true, false)
	stage(email, UserAnonymizePasswordResetCompletionOutputAbsent, false, false)
	stage(phone, UserAnonymizePasswordResetCompletionOutputStaged, false, false)
	if observe() != before {
		t.Fatal("hold, excluded email reset, or rollback changed retained native custody")
	}
	want := before
	want.present, want.marker = false, true
	for range 2 {
		stage(phone, UserAnonymizePasswordResetCompletionOutputStaged, false, true)
		if observe() != want {
			t.Fatal("phone disposal or replay changed original terminal history, pending scope or email output")
		}
	}
}
