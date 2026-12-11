//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestUserAnonymizePasswordResetCompletionOriginsNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize password reset completion origins", testUserAnonymizePasswordResetCompletionOrigins)
}

func testUserAnonymizePasswordResetCompletionOrigins(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, _ *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	request := fresh("reset-completion-origins@example.test", 'O')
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
	read := func(selected kernel.UserAnonymizeCascadeScope, pin UserAnonymizeMaterialSelection, page UserAnonymizePasswordResetCompletionOriginPage) (UserAnonymizePasswordResetCompletionOrigins, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return repository.ListUserAnonymizePasswordResetCompletionOrigins(ctx, tx, selected, pin, page)
	}
	held, err := read(scope, selection, UserAnonymizePasswordResetCompletionOriginPage{Limit: 1})
	if err != nil || !reflect.DeepEqual(held, UserAnonymizePasswordResetCompletionOrigins{Held: true}) {
		t.Fatal("held page inspected custody or advanced before index installation", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), subject); err != nil {
		t.Fatal(err)
	}
	if got, err := read(scope, selection, UserAnonymizePasswordResetCompletionOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePasswordResetCompletionOrigins{}) {
		t.Fatal("unheld discovery accepted a missing physical index")
	}

	// This uses the genuine native replacement schema and command foreign keys.
	// Opaque retained command bytes are fixture data, not a cryptographic change
	// or original user-authentication proof. Discovery must never decode them.
	phoneBase := PhonePasswordResetMigrationSource{Base: MigrationSource{}, Version: 509}
	phoneHistory, err := phoneBase.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, phoneHistory[len(phoneHistory)-1].UpSQL()); err != nil {
		t.Fatal("install native phone replacement owner", err)
	}
	ids := make([]identity.CommandID, 3)
	for i, first := range []byte{1, 208, 251} {
		raw := make([]byte, 16)
		raw[0], raw[15] = first, byte(i+1)
		ids[i], err = identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
		if err != nil {
			t.Fatal(err)
		}
		seedPasswordChangeOrigin(t, ctx, pool, template, raw, string(scope.TenantID), subject, "identity.password.reset-complete", i != 0)
	}
	for i, variant := range []struct{ tenant, user, purpose string }{
		{string(scope.TenantID), subject, "identity.password.change"},
		{string(scope.TenantID), subject, "identity.phone.password-reset-complete"},
		{string(scope.TenantID), signinTestUser, "identity.password.reset-complete"},
		{"other-origins-tenant", subject, "identity.password.reset-complete"},
	} {
		raw := make([]byte, 16)
		raw[0], raw[15] = 100, byte(i+1)
		seedPasswordChangeOrigin(t, ctx, pool, template, raw, variant.tenant, variant.user, variant.purpose, false)
	}
	for i, purpose := range []string{"identity.password.reset-request", "identity.phone.password-reset-request"} {
		raw := make([]byte, 16)
		raw[0], raw[15] = 101, byte(i+1)
		seedPasswordResetCompletionRequestOrigin(t, ctx, pool, template, raw, string(scope.TenantID), purpose)
	}
	history, err := (UserAnonymizePasswordResetCompletionOriginsMigrationSource{Base: phoneBase, Version: 510}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	index := history[len(history)-1]
	if _, err := pool.Raw().Exec(ctx, index.UpSQL()); err != nil {
		t.Fatal("install concurrent origin index", err)
	}
	var ready bool
	if err := pool.Raw().QueryRow(ctx, userAnonymizePasswordResetCompletionOriginsIndexReadySQL).Scan(&ready); err != nil || !ready {
		t.Fatal("the native physical index failed readiness", err)
	}

	snapshot := func() string {
		t.Helper()
		var digest string
		if err := pool.Raw().QueryRow(ctx, `SELECT md5((SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,purpose,command_id)::text FROM identity.commands c)||
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,command_id)::text FROM identity_password.replacements r)||
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,cascade_id,generation,consumer_id)::text FROM identity.user_anonymize_consumers m))`).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	before := snapshot()
	first, err := read(scope, selection, UserAnonymizePasswordResetCompletionOriginPage{Limit: 1})
	if err != nil || !reflect.DeepEqual(first.Commands, ids[:1]) || first.NextCursor != ids[0] || !first.HasMore || first.Held {
		t.Fatal("first binary-ordered page skipped unkeyed custody or advanced from lookahead", err)
	}
	second, err := read(scope, selection, UserAnonymizePasswordResetCompletionOriginPage{Limit: 1, After: first.NextCursor})
	if err != nil || !reflect.DeepEqual(second.Commands, ids[1:2]) || second.NextCursor != ids[1] || !second.HasMore {
		t.Fatal("lookahead or opaque keyed original disappeared on the next page", err)
	}
	last, err := read(scope, selection, UserAnonymizePasswordResetCompletionOriginPage{Limit: 32, After: second.NextCursor})
	if err != nil || !reflect.DeepEqual(last.Commands, ids[2:]) || last.NextCursor != ids[2] || last.HasMore {
		t.Fatal("final bounded page included change/sibling custody", err)
	}
	empty, err := read(scope, selection, UserAnonymizePasswordResetCompletionOriginPage{Limit: 32, After: last.NextCursor})
	if err != nil || !reflect.DeepEqual(empty, UserAnonymizePasswordResetCompletionOrigins{}) {
		t.Fatal("empty tail invented progress", err)
	}
	for _, variant := range []struct {
		name string
		edit func(*kernel.UserAnonymizeCascadeScope, *UserAnonymizeMaterialSelection)
	}{
		{"generation", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) { s.Generation++ }},
		{"tenant", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) {
			s.TenantID = "other-origins-tenant"
		}},
		{"user", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) {
			s.UserID = signinTestUser
		}},
		{"contract", func(_ *kernel.UserAnonymizeCascadeScope, s *UserAnonymizeMaterialSelection) { s.Contract.Version++ }},
		{"fingerprint", func(_ *kernel.UserAnonymizeCascadeScope, s *UserAnonymizeMaterialSelection) {
			s.Contract.Fingerprint[0]++
		}},
		{"retention", func(_ *kernel.UserAnonymizeCascadeScope, s *UserAnonymizeMaterialSelection) {
			s.RetentionPolicyVersion++
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			selected, pin := scope, selection
			variant.edit(&selected, &pin)
			if got, err := read(selected, pin, UserAnonymizePasswordResetCompletionOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePasswordResetCompletionOrigins{}) {
				t.Fatal("mismatched admission returned original custody")
			}
		})
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), subject); err != nil {
		t.Fatal(err)
	}
	held, err = read(scope, selection, UserAnonymizePasswordResetCompletionOriginPage{Limit: 1, After: first.NextCursor})
	if err != nil || !reflect.DeepEqual(held, UserAnonymizePasswordResetCompletionOrigins{Held: true}) {
		t.Fatal("later page reused a stale unheld admission", err)
	}
	wrongHeldSelection := selection
	wrongHeldSelection.Contract.Version++
	if got, err := read(scope, wrongHeldSelection, UserAnonymizePasswordResetCompletionOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePasswordResetCompletionOrigins{}) {
		t.Fatal("legal hold bypassed the exact frozen consumer admission")
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), subject); err != nil {
		t.Fatal(err)
	}
	for _, replacement := range []string{
		`CREATE INDEX replacements_user_anonymize_reset_completion_origins ON identity_password.replacements(tenant_id,command_id,user_id) WHERE purpose='identity.password.reset-complete'`,
		`CREATE INDEX replacements_user_anonymize_reset_completion_origins ON identity_password.replacements(tenant_id,user_id,command_id)`,
		`CREATE INDEX replacements_user_anonymize_reset_completion_origins ON identity_password.replacements(tenant_id,user_id,command_id) WHERE purpose='identity.password.change'`,
		`CREATE UNIQUE INDEX replacements_user_anonymize_reset_completion_origins ON identity_password.replacements(tenant_id,user_id,command_id) WHERE purpose='identity.password.reset-complete'`,
		`CREATE INDEX replacements_user_anonymize_reset_completion_origins ON identity_password.replacements(tenant_id,user_id,command_id DESC) WHERE purpose='identity.password.reset-complete'`,
	} {
		if _, err := pool.Raw().Exec(ctx, `DROP INDEX identity_password.replacements_user_anonymize_reset_completion_origins`); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, replacement); err != nil {
			t.Fatal(err)
		}
		if got, err := read(scope, selection, UserAnonymizePasswordResetCompletionOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePasswordResetCompletionOrigins{}) {
			t.Fatal("same-named wrong physical index admitted discovery")
		}
	}
	if snapshot() != before {
		t.Fatal("discovery changed original history, custody or acknowledgement")
	}
	t.Log("native admitted pages include unkeyed and opaque keyed originals; no command or output parsing participates in discovery")
}

func seedPasswordResetCompletionRequestOrigin(t *testing.T, ctx context.Context, pool *database.Pool, template, command []byte, tenant, purpose string) {
	t.Helper()
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,$2,$3,fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$4`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,$2,$3,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at
 FROM identity.commands WHERE command_id=$4`,
	} {
		if _, err := pool.Raw().Exec(ctx, statement, command, tenant, purpose, template); err != nil {
			t.Fatal("seed request-only custody outside replacement owner", err)
		}
	}
}
