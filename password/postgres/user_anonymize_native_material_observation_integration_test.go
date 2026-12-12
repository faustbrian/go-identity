//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeNativeMaterialObservationNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "native material observation", testNativeMaterialObservation)
}

func testNativeMaterialObservation(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, _ *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	request := fresh("native-material-observation@example.test", 'O')
	original, err := service.Signup(ctx, request)
	if err != nil || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create native credential through signup", err)
	}
	command := base64Command(t, original.Recovery)
	var subject identity.UserID
	if err := pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.registration_bindings WHERE command_id=$1`, command).Scan(&subject); err != nil {
		t.Fatal("read the native signup subject", err)
	}
	repository, err := NewRepository(pool, config.Repository)
	if err != nil {
		t.Fatal(err)
	}
	scope, selection := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: request.TenantID, SubjectID: subject}, command)
	observe := func(call context.Context, selected kernel.UserAnonymizeCascadeScope, pin UserAnonymizeMaterialSelection) (userAnonymizeNativeMaterialObservation, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		return repository.observeUserAnonymizeNativeMaterial(call, tx, selected, pin)
	}
	assertUnknown := func(got userAnonymizeNativeMaterialObservation, err error) {
		t.Helper()
		if err == nil || got != 0 {
			t.Fatal("rejected observation returned native clearance", err)
		}
	}
	if got, err := observe(ctx, scope, selection); err != nil || got != userAnonymizeNativeMaterialHeld {
		t.Fatal("current hold did not precede all optional storage inspection", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	assertUnknown(observe(ctx, scope, selection))
	material := UserAnonymizeMaterialMigrationSource{Base: MigrationSource{}, AddVersion: 400, ValidateVersion: 401, CutoverVersion: 402}
	signin := UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 410, ValidateVersion: 411, CutoverVersion: 412}
	reauth := UserAnonymizeReauthenticationRecordMigrationSource{Base: MigrationSource{}, AddVersion: 420, ValidateVersion: 421, CutoverVersion: 422}
	mfa := UserAnonymizeMFAPrimaryRecordMigrationSource{Base: MigrationSource{}, AddVersion: 430, ValidateVersion: 431, CutoverVersion: 432}
	install := func(source migrations.Source, first migrations.Version) {
		t.Helper()
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load selected native history", err)
		}
		for _, step := range history {
			if step.Version() >= first {
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install selected native history", err)
				}
			}
		}
	}
	for _, source := range []migrations.Source{material, signin, reauth, mfa} {
		install(source, 400)
		assertUnknown(observe(ctx, scope, selection))
	}
	for i, source := range []migrations.Source{
		// Signin origin discovery precedes the optional disposition suffix in
		// the published history contract; unlike the other two indexes, its
		// source accepts native producer history rather than disposed history.
		UserAnonymizeSigninRecordOriginsMigrationSource{Base: MigrationSource{}, Version: 440},
		UserAnonymizeReauthenticationRecordOriginsMigrationSource{Base: reauth, Version: 441},
		UserAnonymizeMFAPrimaryOriginsMigrationSource{Base: mfa, Version: 442},
	} {
		install(source, 440)
		if i < 2 {
			assertUnknown(observe(ctx, scope, selection))
		}
	}
	if got, err := observe(ctx, scope, selection); err != nil || got != userAnonymizeNativeMaterialRemaining {
		t.Fatal("a native retained verifier was reported clear", err)
	}
	for _, edit := range []func(*kernel.UserAnonymizeCascadeScope, *UserAnonymizeMaterialSelection){
		func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) {
			s.TenantID = "foreign-tenant"
		},
		func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) {
			s.UserID = signinTestUser
		},
		func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) { s.Generation++ },
		func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) {
			s.CascadeID = "malformed"
		},
		func(_ *kernel.UserAnonymizeCascadeScope, p *UserAnonymizeMaterialSelection) { p.Contract.Version++ },
		func(_ *kernel.UserAnonymizeCascadeScope, p *UserAnonymizeMaterialSelection) {
			p.Contract.Fingerprint[0]++
		},
		func(_ *kernel.UserAnonymizeCascadeScope, p *UserAnonymizeMaterialSelection) {
			p.RetentionPolicyVersion++
		},
	} {
		selected, pin := scope, selection
		edit(&selected, &pin)
		assertUnknown(observe(ctx, selected, pin))
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := observe(canceled, scope, selection); !errors.Is(err, context.Canceled) || got != 0 {
		t.Fatal("canceled observation returned evidence", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.StageUserAnonymizeMaterialErasure(ctx, tx, scope, selection); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if got, err := repository.observeUserAnonymizeNativeMaterial(ctx, tx, scope, selection); err != nil || got != userAnonymizeNativeMaterialClear {
		_ = tx.Rollback(ctx)
		t.Fatal("native-only observation did not see the caller's staged erasure", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := observe(ctx, scope, selection); err != nil || got != userAnonymizeNativeMaterialRemaining {
		t.Fatal("caller rollback was mistaken for durable native clearance", err)
	}
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.StageUserAnonymizeMaterialErasure(ctx, tx, scope, selection); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := observe(ctx, scope, selection); err != nil || got != userAnonymizeNativeMaterialClear {
		t.Fatal("another subject's ordinary verifier blocked this exact subject", err)
	}
	for _, table := range []string{"signin_records", "reauthentication_records", "mfa_primary_records"} {
		t.Run(table, func(t *testing.T) {
			testNativeMaterialRecordResidue(t, ctx, pool, repository, scope, selection, command, table)
		})
	}
	// An installed name is not a usable physical seek. The live verifier above
	// also established that prerequisites are checked before any residue result.
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE pg_catalog.pg_index SET indisvalid=false WHERE indexrelid='identity_password.mfa_primary_records_user_anonymize_origins'::regclass`); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	got, observeErr := repository.observeUserAnonymizeNativeMaterial(ctx, tx, scope, selection)
	assertUnknown(got, observeErr)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var pending bool
	if err := pool.Raw().QueryRow(ctx, `SELECT u.privacy_disposition='anonymization-pending' AND c.state='pending' FROM identity.users u JOIN identity.user_anonymize_cascades c USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND u.user_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&pending); err != nil || !pending {
		t.Fatal("native observation acknowledged or terminalized the account", err)
	}
}

// These are storage-only fixtures: the observer cannot authenticate or return
// proof payloads. Genuine producer/erasure journeys are covered by each family's
// existing tests; this partition isolates every authoritative residue predicate.
func testNativeMaterialRecordResidue(t *testing.T, ctx context.Context, pool *database.Pool, repository *Repository, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, sourceCommand []byte, table string) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(id))
	purpose := "identity.password.signin"
	if table == "reauthentication_records" {
		purpose = "identity.password.verify"
	}
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) SELECT $1,tenant_id,$3,fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at) SELECT $1,tenant_id,$3,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`,
	} {
		if _, err := tx.Exec(ctx, statement, raw, sourceCommand, purpose); err != nil {
			t.Fatal("retain structural original command custody for the storage fixture", err)
		}
	}
	columns, values := "", ""
	if table == "mfa_primary_records" {
		columns, values = ",record_digest", ",decode(repeat('01',32),'hex')"
	}
	qualified := pgx.Identifier{"identity_password", table}.Sanitize()
	if _, err := tx.Exec(ctx, `INSERT INTO `+qualified+`(proof_id,tenant_id,user_id,command_id,purpose,record`+columns+`) VALUES($1,$2,$3,$4,$5,decode('01','hex')`+values+`)`, string(id), string(scope.TenantID), string(scope.UserID), raw, purpose); err != nil {
		t.Fatal("insert the isolated family's retained storage row", err)
	}
	if got, err := repository.observeUserAnonymizeNativeMaterial(ctx, tx, scope, selection); err != nil || got != userAnonymizeNativeMaterialRemaining {
		t.Fatal("retained native signed-record material was reported clear", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE `+qualified+` SET record=NULL,erased_cascade_id=$2,erased_generation=$3::text::numeric,erased_contract_version=$4,erased_contract_fingerprint=$5,erased_retention_policy_version=$6::text::numeric WHERE proof_id=$1`, string(id), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), selection.Contract.Version, selection.Contract.Fingerprint[:], strconv.FormatUint(selection.RetentionPolicyVersion, 10)); err != nil {
		t.Fatal("stage the family's irreversible storage disposition", err)
	}
	if got, err := repository.observeUserAnonymizeNativeMaterial(ctx, tx, scope, selection); err != nil || got != userAnonymizeNativeMaterialClear {
		t.Fatal("retained structural disposition was confused with live native payload", err)
	}
}
