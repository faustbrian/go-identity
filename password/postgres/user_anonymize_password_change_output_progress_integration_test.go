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

func TestUserAnonymizePasswordChangeOutputProgressNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize password change output progress", testUserAnonymizePasswordChangeOutputProgress)
}

func testUserAnonymizePasswordChangeOutputProgress(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, _ *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	request := fresh("change-output-progress@example.test", 'P')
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
	stage := func(after identity.CommandID, limit int, commit bool) (UserAnonymizePasswordChangeOutputProgressResult, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		result, err := repository.StageUserAnonymizePasswordChangeOutputProgress(ctx, tx, scope, selection, after, limit)
		if err == nil && commit {
			err = tx.Commit(ctx)
		}
		return result, err
	}
	if got, err := stage("", 1, false); err != nil || got != (UserAnonymizePasswordChangeOutputProgressResult{Held: true}) {
		t.Fatal("hold exposed progress or required unselected physical history", err)
	}
	setHold := func(held bool) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=legal_hold_version+1,
 privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), subject, held); err != nil {
			t.Fatal(err)
		}
	}
	setHold(false)
	if got, err := stage("", 1, false); err == nil || got != (UserAnonymizePasswordChangeOutputProgressResult{}) {
		t.Fatal("missing progress history appeared to be empty output custody")
	}
	ids := make([]identity.CommandID, 3)
	for i, first := range []byte{1, 208, 251} {
		raw := make([]byte, 16)
		raw[0], raw[15] = first, byte(i+1)
		ids[i] = identity.CommandID(base64.RawURLEncoding.EncodeToString(raw))
		seedPasswordChangeOrigin(t, ctx, pool, template, raw, string(scope.TenantID), subject, "identity.password.change", i != 0)
	}
	// This real replacement is a different user's candidate, not output custody
	// for the admitted subject, even when its binary ID falls inside the page.
	foreign := make([]byte, 16)
	foreign[0] = 100
	seedPasswordChangeOrigin(t, ctx, pool, template, foreign, string(scope.TenantID), signinTestUser, "identity.password.change", true)
	for _, source := range []migrations.Source{
		UserAnonymizePasswordChangeOriginsMigrationSource{Base: MigrationSource{}, Version: 510},
		kernel.UserAnonymizeSignupOutputMigrationSource{Version: 511, ValidationVersion: 512},
		kernel.UserAnonymizePasswordChangeOutputMigrationSource{Version: 513, ValidationVersion: 514},
		kernel.UserAnonymizePasswordChangeOutputProgressMigrationSource{Version: 515, ValidationVersion: 516},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if step.Version() >= 510 {
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install output progress prerequisites", err)
				}
			}
		}
	}
	protectedSnapshot := func() string {
		t.Helper()
		var digest string
		if err := pool.Raw().QueryRow(ctx, `SELECT md5(
 (SELECT jsonb_agg(to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
 'password_change_output_erased_cascade_id','password_change_output_erased_generation'] ORDER BY c.command_id)::text
 FROM identity.commands c JOIN identity_password.replacements r USING(tenant_id,purpose,command_id) WHERE c.tenant_id=$1 AND r.user_id=$2)
 ||(SELECT to_jsonb(p)::text FROM identity_password.credentials p WHERE tenant_id=$1 AND user_id=$2)
 ||(SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id)::text FROM identity_password.replacements r WHERE tenant_id=$1 AND user_id=$2)
 ||(SELECT (to_jsonb(m)-ARRAY['password_change_output_after','password_change_output_exhausted','password_change_output_updated_at'])::text
 FROM identity.user_anonymize_consumers m WHERE tenant_id=$1 AND cascade_id=$3 AND generation=1 AND consumer_id='identity/password'))`,
			string(scope.TenantID), subject, string(scope.CascadeID)).Scan(&digest); err != nil {
			t.Fatal("read protected input, original receipt, verifier and consumer custody", err)
		}
		return digest
	}
	protectedBefore := protectedSnapshot()
	read := func() (identity.CommandID, bool, int, int) {
		t.Helper()
		var after []byte
		var exhausted bool
		var erased, foreignErased int
		if err := pool.Raw().QueryRow(ctx, `SELECT password_change_output_after,password_change_output_exhausted
 FROM identity.user_anonymize_consumers WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1 AND consumer_id='identity/password'`, string(scope.TenantID), string(scope.CascadeID)).Scan(&after, &exhausted); err != nil {
			t.Fatal(err)
		}
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER (WHERE r.user_id=$2),count(*) FILTER (WHERE r.user_id<>$2)
 FROM identity.commands c JOIN identity_password.replacements r USING(tenant_id,purpose,command_id)
 WHERE c.tenant_id=$1 AND c.password_change_output_erased_cascade_id IS NOT NULL`, string(scope.TenantID), subject).Scan(&erased, &foreignErased); err != nil {
			t.Fatal(err)
		}
		var cursor identity.CommandID
		if len(after) != 0 {
			cursor = identity.CommandID(base64.RawURLEncoding.EncodeToString(after))
		}
		return cursor, exhausted, erased, foreignErased
	}
	if got, err := stage("", 2, false); err != nil || got.After != ids[1] || got.Disposed != 1 || got.Absent != 1 || got.Exhausted {
		t.Fatal("provisional output page did not inspect canonical candidates independently", err)
	}
	if after, exhausted, erased, foreignErased := read(); after != "" || exhausted || erased != 0 || foreignErased != 0 {
		t.Fatal("rollback preserved generated-output disposition or progress")
	}
	first, err := stage("", 2, true)
	if err != nil || first.After != ids[1] || first.Disposed != 1 || first.Absent != 1 || first.Exhausted {
		t.Fatal("committed page lost its native binary boundary", err)
	}
	if got, err := stage("", 2, true); err == nil || got != (UserAnonymizePasswordChangeOutputProgressResult{}) {
		t.Fatal("uncertain-commit retry consumed a later page using stale predecessor")
	}
	if after, exhausted, erased, foreignErased := read(); after != ids[1] || exhausted || erased != 1 || foreignErased != 0 {
		t.Fatal("output disposition and progress did not commit at the same exact boundary")
	}
	setHold(true)
	if got, err := stage(ids[1], 2, true); err != nil || got != (UserAnonymizePasswordChangeOutputProgressResult{Held: true}) {
		t.Fatal("later hold exposed saved cursor or advanced output work", err)
	}
	setHold(false)
	last, err := stage(ids[1], 2, true)
	if err != nil || last.After != ids[2] || last.Disposed != 1 || last.Absent != 0 || !last.Exhausted {
		t.Fatal("final output page did not record only this family's exhaustion", err)
	}
	if after, exhausted, erased, foreignErased := read(); after != ids[2] || !exhausted || erased != 2 || foreignErased != 0 {
		t.Fatal("output exhaustion escaped its subject or lost final disposition")
	}
	if got, err := stage(ids[2], 2, true); err != nil || got != (UserAnonymizePasswordChangeOutputProgressResult{After: ids[2], Exhausted: true}) {
		t.Fatal("retry of exhausted family invented new disposal work", err)
	}
	if protectedSnapshot() != protectedBefore {
		t.Fatal("output family sweep changed prepared input, original receipt, verifier, replacement or unrelated consumer state")
	}
}
