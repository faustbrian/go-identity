//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"io/fs"
	"reflect"
	"testing"

	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizePhoneResetRequestOriginsNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "phone request origin projection", testUserAnonymizePhoneResetRequestOrigins)
}

// Real signup supplies the admitted subject and native journal schema. Opaque
// projection records below test paging and relational disagreement, not genuine
// phone issuance or the kernel eraser's independent original-plan admission.
func testUserAnonymizePhoneResetRequestOrigins(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, _ *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	request := fresh("phone-request-origins@example.test", 'O')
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
	read := func(tx pgx.Tx, selected kernel.UserAnonymizeCascadeScope, page UserAnonymizePhoneResetRequestOriginPage) (UserAnonymizePhoneResetRequestOrigins, error) {
		t.Helper()
		return repository.ListUserAnonymizePhoneResetRequestOrigins(ctx, tx, selected, selection, page)
	}
	observe := func(page UserAnonymizePhoneResetRequestOriginPage) (UserAnonymizePhoneResetRequestOrigins, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return read(tx, scope, page)
	}
	if got, err := observe(UserAnonymizePhoneResetRequestOriginPage{Limit: 1}); err != nil || !reflect.DeepEqual(got, UserAnonymizePhoneResetRequestOrigins{Held: true}) {
		t.Fatal("held discovery inspected absent index or returned progress", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), subject); err != nil {
		t.Fatal(err)
	}
	if got, err := observe(UserAnonymizePhoneResetRequestOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePhoneResetRequestOrigins{}) {
		t.Fatal("unheld discovery accepted an unsupported origin index")
	}
	for _, source := range []struct {
		files fs.FS
		name  string
	}{
		{issuerpg.PasswordResetDeliveryIndexMigrations(), "001_password_reset_delivery_origins.sql"},
		{issuerpg.PhoneResetDeliveryIndexMigrations(), "001_phone_password_reset_origins.sql"},
	} {
		wire, err := fs.ReadFile(source.files, source.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, string(wire)); err != nil {
			t.Fatal("install exact native origin index", err)
		}
	}
	for _, source := range []migrations.Source{
		kernel.UserAnonymizeSignupOutputMigrationSource{Version: 520, ValidationVersion: 521},
		kernel.UserAnonymizePasswordChangeOutputMigrationSource{Version: 522, ValidationVersion: 523},
		kernel.UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 524, ValidationVersion: 525},
		kernel.UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 526, ValidationVersion: 527},
		kernel.UserAnonymizePasswordResetRequestOutputMigrationSource{Version: 528, ValidationVersion: 529},
		kernel.UserAnonymizePhoneResetRequestOutputMigrationSource{Version: 530, ValidationVersion: 531},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install immutable native output projections", err)
			}
		}
	}
	var ids []identity.CommandID
	for i, first := range []byte{251, 208, 1, 253} {
		key := make([]byte, 16)
		key[0] = first
		id := identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
		ids = append(ids, id)
		var profile *int16
		var started *int64
		var ciphertext []byte
		if i != 1 {
			profile, started, ciphertext = new(int16(2)), new(int64(1)), []byte{0xa0}
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,tenant_id,'identity.phone.password-reset-request',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at,
 preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext)
 SELECT $1,tenant_id,'identity.phone.password-reset-request',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at,$3::smallint,$4::bigint,$4::bigint,$5::bytea
 FROM identity.commands WHERE command_id=$2;
INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,state,
 origin_command_id,origin_fingerprint,origin_generation,subject_id,signed_issued_at,signed_not_before,signing_key_id,payload_digest,created_at)
 SELECT c.tenant_id,'identity.phone.password-reset-complete',1,sha256($1::bytea),$6,decode(repeat('02',32),'hex'),date_trunc('second',now())+interval '1 hour',1,
 CASE WHEN $7::integer%2=0 THEN 'expired' ELSE 'issued' END,$6,k.fingerprint,c.generation,$8,date_trunc('second',now()),date_trunc('second',now()),'fixture-key',decode(repeat('03',32),'hex'),date_trunc('second',now())
 FROM identity.commands c JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id) WHERE c.command_id=$1`,
			pgx.QueryExecModeSimpleProtocol, key, template, profile, started, ciphertext, string(id), i, subject); err != nil {
			t.Fatal("seed bounded native-shape phone request origin projections", err)
		}
	}
	for i, id := range ids {
		got, err := observe(UserAnonymizePhoneResetRequestOriginPage{After: func() identity.CommandID {
			if i == 0 {
				return ""
			}
			return ids[i-1]
		}(), Limit: 1})
		want := UserAnonymizePhoneResetRequestOrigins{NextCursor: id, Drained: i == len(ids)-1}
		if i != 1 {
			want.Commands = []identity.CommandID{id}
		}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("native text-window projection skipped, duplicated or stalled on an absent output", err)
		}
	}
	if got, err := observe(UserAnonymizePhoneResetRequestOriginPage{After: ids[len(ids)-1], Limit: 1}); err != nil || !reflect.DeepEqual(got, UserAnonymizePhoneResetRequestOrigins{Drained: true}) {
		t.Fatal("exhausted candidate window did not explicitly drain", err)
	}
	for _, variant := range []struct {
		name string
		edit func(*kernel.UserAnonymizeCascadeScope)
	}{
		{"generation", func(s *kernel.UserAnonymizeCascadeScope) { s.Generation++ }},
		{"subject", func(s *kernel.UserAnonymizeCascadeScope) { s.UserID = signinTestUser }},
		{"tenant", func(s *kernel.UserAnonymizeCascadeScope) { s.TenantID = "other-phone-origin-tenant" }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			foreign := scope
			variant.edit(&foreign)
			if got, err := read(tx, foreign, UserAnonymizePhoneResetRequestOriginPage{Limit: 1}); err == nil || !reflect.DeepEqual(got, UserAnonymizePhoneResetRequestOrigins{}) {
				t.Fatal("foreign admission returned original request progress")
			}
		})
	}
	probePhoneResetRequestOriginProjectionPlans(t, ctx, pool, scope, template)
}

// The actual request-erasure consumer calls this before and after disposal.
// Its original claim/plan/grant, not projection-only rows above, prove that
// current discovery remains useful while never substituting for erasure.
func testNativePhoneResetRequestOrigins(t *testing.T, ctx context.Context, pool *database.Pool, config Config, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, original identity.CommandID, retained bool) {
	t.Helper()
	repository, err := NewRepository(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	got, err := repository.ListUserAnonymizePhoneResetRequestOrigins(ctx, tx, scope, selection, UserAnonymizePhoneResetRequestOriginPage{Limit: 1})
	want := UserAnonymizePhoneResetRequestOrigins{NextCursor: original, Drained: true}
	if retained {
		want.Commands = []identity.CommandID{original}
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("actual original request discovery did not match its retained or disposed output", err)
	}
}
