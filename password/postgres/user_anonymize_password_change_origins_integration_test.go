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

func TestUserAnonymizePasswordChangeOriginsNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize password change origins", testUserAnonymizePasswordChangeOrigins)
}

func testUserAnonymizePasswordChangeOrigins(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, _ *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	request := fresh("change-origins@example.test", 'O')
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
	read := func(selected kernel.UserAnonymizeCascadeScope, pin UserAnonymizeMaterialSelection, page UserAnonymizePasswordChangeOriginPage) (UserAnonymizePasswordChangeOrigins, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return repository.ListUserAnonymizePasswordChangeOrigins(ctx, tx, selected, pin, page)
	}
	held, err := read(scope, selection, UserAnonymizePasswordChangeOriginPage{Limit: 1})
	if err != nil || !reflect.DeepEqual(held, UserAnonymizePasswordChangeOrigins{Held: true}) {
		t.Fatal("held page inspected custody or advanced before index installation", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), subject); err != nil {
		t.Fatal(err)
	}
	if got, err := read(scope, selection, UserAnonymizePasswordChangeOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePasswordChangeOrigins{}) {
		t.Fatal("unheld discovery accepted a missing physical index")
	}

	// This uses the genuine native replacement schema and command foreign keys.
	// Opaque retained command bytes are fixture data, not a cryptographic change
	// or original user-authentication proof. Discovery must never decode them.
	ids := make([]identity.CommandID, 3)
	for i, first := range []byte{1, 208, 251} {
		raw := make([]byte, 16)
		raw[0], raw[15] = first, byte(i+1)
		ids[i], err = identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
		if err != nil {
			t.Fatal(err)
		}
		seedPasswordChangeOrigin(t, ctx, pool, template, raw, string(scope.TenantID), subject, "identity.password.change", i != 0)
	}
	for i, variant := range []struct{ tenant, user, purpose string }{
		{string(scope.TenantID), subject, "identity.password.reset-complete"},
		{string(scope.TenantID), signinTestUser, "identity.password.change"},
		{"other-origins-tenant", subject, "identity.password.change"},
	} {
		raw := make([]byte, 16)
		raw[0], raw[15] = 100, byte(i+1)
		seedPasswordChangeOrigin(t, ctx, pool, template, raw, variant.tenant, variant.user, variant.purpose, false)
	}
	history, err := (UserAnonymizePasswordChangeOriginsMigrationSource{Base: MigrationSource{}, Version: 510}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	index := history[len(history)-1]
	if _, err := pool.Raw().Exec(ctx, index.UpSQL()); err != nil {
		t.Fatal("install concurrent origin index", err)
	}
	var ready bool
	if err := pool.Raw().QueryRow(ctx, userAnonymizePasswordChangeOriginsIndexReadySQL).Scan(&ready); err != nil || !ready {
		t.Fatal("the native physical index failed readiness", err)
	}

	// A legitimate prior cleanup must remain a candidate. Use the existing
	// bounded writer and its authentic guards rather than inventing a marker.
	signupHistory, err := (kernel.UserAnonymizeSignupOutputMigrationSource{Version: 511, ValidationVersion: 512}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	changeHistory, err := (kernel.UserAnonymizePasswordChangeOutputMigrationSource{Version: 513, ValidationVersion: 514}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range append(signupHistory, changeHistory...) {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install existing output guards", err)
		}
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cleanup, err := kernel.StageUserAnonymizePasswordChangeOutputErasure(ctx, tx, scope, ids[1], kernel.UserAnonymizePasswordChangeOutputSelection{Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion})
	if err != nil || cleanup.Status != kernel.UserAnonymizePasswordChangeOutputStaged {
		_ = tx.Rollback(ctx)
		t.Fatal("existing bounded output writer did not establish the cleaned partition", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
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
	first, err := read(scope, selection, UserAnonymizePasswordChangeOriginPage{Limit: 1})
	if err != nil || !reflect.DeepEqual(first.Commands, ids[:1]) || first.NextCursor != ids[0] || !first.HasMore || first.Held {
		t.Fatal("first binary-ordered page skipped unkeyed custody or advanced from lookahead", err)
	}
	second, err := read(scope, selection, UserAnonymizePasswordChangeOriginPage{Limit: 1, After: first.NextCursor})
	if err != nil || !reflect.DeepEqual(second.Commands, ids[1:2]) || second.NextCursor != ids[1] || !second.HasMore {
		t.Fatal("lookahead or previously cleaned original disappeared on the next page", err)
	}
	last, err := read(scope, selection, UserAnonymizePasswordChangeOriginPage{Limit: 32, After: second.NextCursor})
	if err != nil || !reflect.DeepEqual(last.Commands, ids[2:]) || last.NextCursor != ids[2] || last.HasMore {
		t.Fatal("final bounded page included reset/sibling custody", err)
	}
	empty, err := read(scope, selection, UserAnonymizePasswordChangeOriginPage{Limit: 32, After: last.NextCursor})
	if err != nil || !reflect.DeepEqual(empty, UserAnonymizePasswordChangeOrigins{}) {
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
			if got, err := read(selected, pin, UserAnonymizePasswordChangeOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePasswordChangeOrigins{}) {
				t.Fatal("mismatched admission returned original custody")
			}
		})
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), subject); err != nil {
		t.Fatal(err)
	}
	held, err = read(scope, selection, UserAnonymizePasswordChangeOriginPage{Limit: 1, After: first.NextCursor})
	if err != nil || !reflect.DeepEqual(held, UserAnonymizePasswordChangeOrigins{Held: true}) {
		t.Fatal("later page reused a stale unheld admission", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), subject); err != nil {
		t.Fatal(err)
	}
	for _, replacement := range []string{
		`CREATE INDEX replacements_user_anonymize_change_origins ON identity_password.replacements(tenant_id,command_id,user_id) WHERE purpose='identity.password.change'`,
		`CREATE INDEX replacements_user_anonymize_change_origins ON identity_password.replacements(tenant_id,user_id,command_id)`,
		`CREATE INDEX replacements_user_anonymize_change_origins ON identity_password.replacements(tenant_id,user_id,command_id) WHERE purpose='identity.password.reset-complete'`,
	} {
		if _, err := pool.Raw().Exec(ctx, `DROP INDEX identity_password.replacements_user_anonymize_change_origins`); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, replacement); err != nil {
			t.Fatal(err)
		}
		if got, err := read(scope, selection, UserAnonymizePasswordChangeOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePasswordChangeOrigins{}) {
			t.Fatal("same-named wrong physical index admitted discovery")
		}
	}
	if snapshot() != before {
		t.Fatal("discovery changed original history, custody or acknowledgement")
	}
	t.Log("native admitted pages include unkeyed, keyed-present and legitimately cleaned originals; output existence remains the bounded writer's separate decision")
}

func seedPasswordChangeOrigin(t *testing.T, ctx context.Context, pool *database.Pool, template, command []byte, tenant, user, purpose string, output bool) {
	t.Helper()
	var profile *int16
	var started *int64
	var generated []byte
	if output {
		profile, started, generated = new(int16(2)), new(int64(1)), []byte{0xa0}
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,$2,$3,fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$4`, []any{command, tenant, purpose, template}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at,
 preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext)
 SELECT $1,$2,$3,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at,$5::smallint,$6::bigint,$6::bigint,$7::bytea
 FROM identity.commands WHERE command_id=$4`, []any{command, tenant, purpose, template, profile, started, generated}},
		{`INSERT INTO identity_password.replacements(tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
 VALUES($1,$2,$3,$4,'password',1,2,decode(repeat('03',32),'hex'))`, []any{tenant, command, purpose, user}},
	} {
		if _, err := pool.Raw().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed native checked original replacement custody", err)
		}
	}
}
