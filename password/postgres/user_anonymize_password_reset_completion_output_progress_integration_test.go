//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"testing"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestUserAnonymizePasswordResetCompletionOutputProgressNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize email reset-completion output progress", testUserAnonymizePasswordResetCompletionOutputProgress)
}

func testUserAnonymizePasswordResetCompletionOutputProgress(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, _ *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	request := fresh("email-reset-output-progress@example.test", 'E')
	original, err := service.Signup(ctx, request)
	if err != nil || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native signup fixture failed", err)
	}
	template := base64Command(t, original.Recovery)
	var subject string
	if err := pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.registration_bindings WHERE command_id=$1`, template).Scan(&subject); err != nil {
		t.Fatal(err)
	}
	scope, selection := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: request.TenantID, SubjectID: identity.UserID(subject)}, template)
	repository, err := NewRepository(pool, config.Repository)
	if err != nil {
		t.Fatal(err)
	}
	stage := func(after identity.CommandID, limit int, commit bool) (UserAnonymizePasswordResetCompletionOutputProgressResult, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		result, err := repository.StageUserAnonymizePasswordResetCompletionOutputProgress(ctx, tx, scope, selection, after, limit)
		if err == nil && commit {
			err = tx.Commit(ctx)
		}
		return result, err
	}
	setHold := func(held bool) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=legal_hold_version+1,
 privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), subject, held); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := stage("", 1, false); err != nil || got != (UserAnonymizePasswordResetCompletionOutputProgressResult{Held: true}) {
		t.Fatal("held email-reset family inspected progress before optional history rollout", err)
	}
	setHold(false)
	if got, err := stage("", 1, false); err == nil || got != (UserAnonymizePasswordResetCompletionOutputProgressResult{}) {
		t.Fatal("missing email-reset progress history appeared to be empty output custody")
	}
	for _, source := range []migrations.Source{
		PhonePasswordResetMigrationSource{Base: MigrationSource{}, Version: 509},
		UserAnonymizePasswordResetCompletionOriginsMigrationSource{Base: MigrationSource{}, Version: 510},
		kernel.UserAnonymizeSignupOutputMigrationSource{Version: 511, ValidationVersion: 512},
		kernel.UserAnonymizePasswordChangeOutputMigrationSource{Version: 513, ValidationVersion: 514},
		kernel.UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 515, ValidationVersion: 516},
		kernel.UserAnonymizePasswordResetCompletionOutputProgressMigrationSource{Version: 517, ValidationVersion: 518},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if step.Version() >= 509 {
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install email-reset output progress prerequisites", err)
				}
			}
		}
	}
	if got, err := stage("", 16, false); err != nil || got != (UserAnonymizePasswordResetCompletionOutputProgressResult{Exhausted: true}) {
		t.Fatal("empty native email-reset family could not stage provisional exhaustion", err)
	}
	ids := make([]identity.CommandID, 3)
	for i, first := range []byte{1, 104, 208} {
		raw := make([]byte, 16)
		raw[0], raw[15] = first, byte(i+1)
		ids[i] = identity.CommandID(base64.RawURLEncoding.EncodeToString(raw))
		seedPasswordChangeOrigin(t, ctx, pool, template, raw, string(scope.TenantID), subject, "identity.password.reset-complete", i != 0)
	}
	// These real native rows sort inside the email page but belong to independent
	// owners or subjects. None may change or become this family's successor.
	for i, keeper := range []struct{ tenant, user, purpose string }{
		{string(scope.TenantID), subject, "identity.phone.password-reset-complete"},
		{string(scope.TenantID), subject, "identity.password.change"},
		{string(scope.TenantID), signinTestUser, "identity.password.reset-complete"},
		{"other-email-reset-tenant", subject, "identity.password.reset-complete"},
	} {
		raw := make([]byte, 16)
		raw[0], raw[15] = byte(100+i), 7
		seedPasswordChangeOrigin(t, ctx, pool, template, raw, keeper.tenant, keeper.user, keeper.purpose, true)
	}
	requestOrigin := make([]byte, 16)
	requestOrigin[0], requestOrigin[15] = 102, 9
	seedPasswordResetCompletionRequestOrigin(t, ctx, pool, template, requestOrigin, string(scope.TenantID), "identity.password.reset-request")
	protectedSnapshot := func() string {
		t.Helper()
		var digest string
		if err := pool.Raw().QueryRow(ctx, `SELECT md5(jsonb_build_object(
 'commands',(SELECT jsonb_agg(CASE WHEN c.tenant_id=$1 AND c.purpose='identity.password.reset-complete'
 AND EXISTS(SELECT 1 FROM identity_password.replacements r WHERE (r.tenant_id,r.purpose,r.command_id)=(c.tenant_id,c.purpose,c.command_id) AND r.user_id=$2)
 THEN to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','password_reset_output_erased_cascade_id','password_reset_output_erased_generation'] ELSE to_jsonb(c) END
 ORDER BY c.tenant_id,c.purpose,c.command_id) FROM identity.commands c),
 'inputs',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,command_id) FROM identity.request_key_mappings m),
 'verifier',(SELECT to_jsonb(p) FROM identity_password.credentials p WHERE tenant_id=$1 AND user_id=$2),
 'replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,purpose,command_id) FROM identity_password.replacements r),
 'consumer',(SELECT to_jsonb(m)-ARRAY['password_reset_completion_output_after','password_reset_completion_output_exhausted','password_reset_completion_output_updated_at']
 FROM identity.user_anonymize_consumers m WHERE tenant_id=$1 AND cascade_id=$3 AND generation=1 AND consumer_id='identity/password'))::text)`,
			string(scope.TenantID), subject, string(scope.CascadeID)).Scan(&digest); err != nil {
			t.Fatal("observe original inputs, receipts, keeper outputs and native replacement custody", err)
		}
		return digest
	}
	protectedBefore := protectedSnapshot()
	read := func() (identity.CommandID, bool, int) {
		t.Helper()
		var after []byte
		var exhausted bool
		var erased int
		if err := pool.Raw().QueryRow(ctx, `SELECT password_reset_completion_output_after,password_reset_completion_output_exhausted
 FROM identity.user_anonymize_consumers WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1 AND consumer_id='identity/password'`,
			string(scope.TenantID), string(scope.CascadeID)).Scan(&after, &exhausted); err != nil {
			t.Fatal(err)
		}
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands c JOIN identity_password.replacements r USING(tenant_id,purpose,command_id)
 WHERE c.tenant_id=$1 AND r.user_id=$2 AND c.purpose='identity.password.reset-complete' AND c.password_reset_output_erased_cascade_id IS NOT NULL`,
			string(scope.TenantID), subject).Scan(&erased); err != nil {
			t.Fatal(err)
		}
		var cursor identity.CommandID
		if len(after) != 0 {
			cursor = identity.CommandID(base64.RawURLEncoding.EncodeToString(after))
		}
		return cursor, exhausted, erased
	}
	if got, err := stage("", 2, false); err != nil || got.After != ids[1] || got.Disposed != 1 || got.Absent != 1 || got.Exhausted {
		t.Fatal("email page failed independent output classification or canonical binary ordering", err)
	}
	if after, exhausted, erased := read(); after != "" || exhausted || erased != 0 {
		t.Fatal("rollback retained generated email output disposition or scheduling state")
	}
	if got, err := stage("", 2, true); err != nil || got.After != ids[1] || got.Disposed != 1 || got.Absent != 1 || got.Exhausted {
		t.Fatal("first committed email page lost its output-only boundary", err)
	}
	if got, err := stage("", 2, true); err == nil || got != (UserAnonymizePasswordResetCompletionOutputProgressResult{}) {
		t.Fatal("stale predecessor consumed a different email reset-completion page")
	}
	if after, exhausted, erased := read(); after != ids[1] || exhausted || erased != 1 {
		t.Fatal("uncertain-commit retry changed durable email-output progress")
	}
	setHold(true)
	if got, err := stage(ids[1], 2, true); err != nil || got != (UserAnonymizePasswordResetCompletionOutputProgressResult{Held: true}) {
		t.Fatal("later hold exposed saved email-output progress or staged new work", err)
	}
	setHold(false)
	if got, err := stage(ids[1], 1, true); err != nil || got.After != ids[2] || !got.Exhausted || got.Disposed != 1 || got.Absent != 0 {
		t.Fatal("final email-reset page did not record only this family's exhaustion", err)
	}
	if after, exhausted, erased := read(); after != ids[2] || !exhausted || erased != 2 {
		t.Fatal("email-output exhaustion did not commit with final disposition")
	}
	if got, err := stage(ids[2], 1, true); err != nil || got != (UserAnonymizePasswordResetCompletionOutputProgressResult{After: ids[2], Exhausted: true}) {
		t.Fatal("exhausted email-output retry invented more work", err)
	}
	if protectedSnapshot() != protectedBefore {
		t.Fatal("email-output paging changed input, receipt, verifier, phone/change/request outputs or another scope")
	}
}
