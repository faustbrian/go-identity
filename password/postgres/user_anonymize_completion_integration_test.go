//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizePasswordCompletionNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "password anonymization completion", testUserAnonymizePasswordCompletion)
}

// A genuine signup leaves a native verifier, a generated signup output and a
// keyed signup input. Only after every one is erased through its own owner may
// the Password consumer seal its single checkpoint.
func testUserAnonymizePasswordCompletion(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, _ *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	request := fresh("password-completion@example.test", 'C')
	original, err := service.Signup(ctx, request)
	if err != nil || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create native Password custody through signup", err)
	}
	if other, err := service.Signup(ctx, fresh("password-completion-other@example.test", 'D')); err != nil || other.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create an unrelated Password subject", err)
	}
	command := base64Command(t, original.Recovery)
	var subject identity.UserID
	if err := pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.registration_bindings WHERE command_id=$1`, command).Scan(&subject); err != nil {
		t.Fatal("read the native signup subject", err)
	}
	scope, material := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: request.TenantID, SubjectID: subject}, command)
	installPasswordCompletionHistory(t, ctx, pool)

	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{0x61})
	if err != nil {
		t.Fatal(err)
	}
	completion, err := NewAnonymizedPasswordCompletion(pool, PasswordAnonymizationCompletionConfiguration{
		Repository: config.Repository, ConsumerContract: material.Contract, RetentionPolicyVersion: material.RetentionPolicyVersion,
		CurrentKeyVersion: 3, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{3: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	complete := func(want PasswordAnonymizationCompletionState) PasswordAnonymizationCompletionResult {
		t.Helper()
		got, err := completion.Complete(ctx, scope)
		if err != nil || got.State != want {
			t.Fatal("unexpected Password completion", want, got.State, err)
		}
		return got
	}
	absent := func() {
		t.Helper()
		if _, err := completion.Status(ctx, scope); !errors.Is(err, ErrPasswordAnonymizationCheckpointAbsent) {
			t.Fatal("a pending consumer acquired a checkpoint", err)
		}
	}
	complete(PasswordAnonymizationHeld)
	absent()
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	complete(PasswordAnonymizationRemaining)
	absent()

	erasePasswordCompletionResidue(t, ctx, pool, service, config, scope, material, func() {
		// Each owner's erasure alone is not clearance while another remains.
		complete(PasswordAnonymizationRemaining)
	})

	for _, family := range []string{"input", "output"} {
		testPasswordFirstSetResidue(t, ctx, pool, scope, material, command, family)
	}
	testPasswordUnattributedPreparation(t, ctx, pool, scope, material, command)
	applied := complete(PasswordAnonymizationApplied)
	record := applied.Acknowledgement.Record()
	if record.ConsumerID != "identity/password" || record.CascadeID != scope.CascadeID || record.Generation != scope.Generation ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.EvidenceKeyVersion != 3 {
		t.Fatal("the checkpoint does not describe this exact Password consumer generation")
	}
	wire, _ := applied.Acknowledgement.MarshalBinary()
	again := complete(PasswordAnonymizationApplied)
	if replay, _ := again.Acknowledgement.MarshalBinary(); !bytes.Equal(wire, replay) {
		t.Fatal("a retry sealed a second checkpoint instead of returning the first")
	}
	// A hold placed after the checkpoint does not hide it. Native placement
	// also advances the privacy epoch.
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		held := complete(PasswordAnonymizationApplied)
		if replay, _ := held.Acknowledgement.MarshalBinary(); !bytes.Equal(wire, replay) {
			t.Fatal("a later hold replaced the committed checkpoint")
		}
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	status, err := completion.Status(ctx, scope)
	if read, _ := status.MarshalBinary(); err != nil || !bytes.Equal(wire, read) {
		t.Fatal("status did not authenticate the committed checkpoint", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source, err := completion.ReadUserAnonymizePasswordCompletion(ctx, tx, scope)
	_ = tx.Rollback(ctx)
	if read, _ := source.MarshalBinary(); err != nil || !bytes.Equal(wire, read) {
		t.Fatal("the trusted completion source did not read the checkpoint", err)
	}
	foreign := scope
	foreign.Generation++
	if _, err := completion.Status(ctx, foreign); !errors.Is(err, ErrPasswordAnonymizationCheckpointAbsent) {
		t.Fatal("another generation inherited the checkpoint", err)
	}
	rotated, _ := identity.NewLifecycleAcknowledgementEvidenceKey(4, [32]byte{0x62})
	stranger, err := NewAnonymizedPasswordCompletion(pool, PasswordAnonymizationCompletionConfiguration{
		Repository: config.Repository, ConsumerContract: material.Contract, RetentionPolicyVersion: material.RetentionPolicyVersion,
		CurrentKeyVersion: 4, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{4: rotated},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stranger.Status(ctx, scope); err == nil || errors.Is(err, ErrPasswordAnonymizationCheckpointAbsent) {
		t.Fatal("a checkpoint sealed under a dropped key was accepted or hidden", err)
	}
	if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity_password.user_anonymize_acknowledgements WHERE tenant_id=$1`, string(scope.TenantID)); err == nil {
		t.Fatal("the Password checkpoint was mutable")
	}
	var pending bool
	if err := pool.Raw().QueryRow(ctx, `SELECT u.privacy_disposition='anonymization-pending' AND c.state='pending' FROM identity.users u JOIN identity.user_anonymize_cascades c USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND u.user_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&pending); err != nil || !pending {
		t.Fatal("the consumer checkpoint terminalized the account", err)
	}
}

func installPasswordCompletionHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	material := UserAnonymizeMaterialMigrationSource{Base: MigrationSource{}, AddVersion: 400, ValidateVersion: 401, CutoverVersion: 402}
	signin := UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 410, ValidateVersion: 411, CutoverVersion: 412}
	reauth := UserAnonymizeReauthenticationRecordMigrationSource{Base: MigrationSource{}, AddVersion: 420, ValidateVersion: 421, CutoverVersion: 422}
	mfa := UserAnonymizeMFAPrimaryRecordMigrationSource{Base: MigrationSource{}, AddVersion: 430, ValidateVersion: 431, CutoverVersion: 432}
	input := kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 13}, Version: 14}
	shared := kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 506, ValidationVersion: 507}
	change := kernel.UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 508}
	signupInput := kernel.UserAnonymizeSignupInputMigrationSource{Base: change, Version: 509}
	for _, selected := range []struct {
		source migrations.Source
		first  migrations.Version
	}{
		{material, 400}, {signin, 410}, {reauth, 420}, {mfa, 430},
		{UserAnonymizeSigninRecordOriginsMigrationSource{Base: MigrationSource{}, Version: 440}, 440},
		{UserAnonymizeReauthenticationRecordOriginsMigrationSource{Base: reauth, Version: 441}, 441},
		{UserAnonymizeMFAPrimaryOriginsMigrationSource{Base: mfa, Version: 442}, 442},
		{kernel.UserAnonymizeSignupOutputMigrationSource{Version: 504, ValidationVersion: 505}, 504},
		{signupInput, 506},
		{kernel.UserAnonymizePasswordChangeInputObservationMigrationSource{Base: signupInput, Version: 510, IndexVersion: 511}, 510},
		{UserAnonymizeCompletionMigrationSource{Version: 520}, 520},
	} {
		history, err := selected.source.Load(ctx)
		if err != nil {
			t.Fatal("load Password completion prerequisites", err)
		}
		for _, step := range history {
			if step.Version() >= selected.first {
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install Password completion prerequisite", step.Name(), err)
				}
			}
		}
	}
}

// A first password set (OTP or OAuth) is keyed under the user's own actor and
// never attaches a replacement row; both its sealed input and its prepared
// output must keep the checkpoint pending. Storage fixture only, rolled back.
func testPasswordFirstSetResidue(t *testing.T, ctx context.Context, pool *database.Pool, scope kernel.UserAnonymizeCascadeScope, material UserAnonymizeMaterialSelection, sourceCommand []byte, family string) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(id))
	output, input := "NULL", "NULL"
	if family == "output" {
		output = "decode(repeat('21',48),'hex')"
	} else {
		input = "decode(repeat('22',64),'hex')"
	}
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) SELECT $1,tenant_id,'identity.password.set',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at) SELECT $1,tenant_id,'identity.password.set',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`,
	} {
		if _, err := tx.Exec(ctx, statement, raw, sourceCommand); err != nil {
			t.Fatal("retain structural first-password command custody", err)
		}
	}
	if family == "output" {
		if _, err := tx.Exec(ctx, `UPDATE identity.commands SET preparation_profile=1,preparation_started_generation=generation,preparation_ciphertext_generation=generation,preparation_ciphertext=`+output+` WHERE command_id=$1`, raw); err != nil {
			t.Fatal("retain the first-password prepared output", err)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES('first-password',decode(repeat('25',32),'hex')) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal("register the fixture request-key namespace", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT 'first-password',tenant_id,$3,'user','POST','identity.password.set',decode(repeat('23',32),'hex'),$1,fingerprint,fingerprint_key_version,safe_fields,
 CASE WHEN `+input+` IS NULL THEN NULL ELSE decode(repeat('24',32),'hex') END,`+input+`
 FROM identity.identity_command_id_claims WHERE command_id=$2`, raw, sourceCommand, string(scope.UserID)); err != nil {
		t.Fatal("retain the first-password keyed mapping", err)
	}
	got, err := kernel.ObserveUserAnonymizePasswordKernelResidue(ctx, tx, scope, kernel.UserAnonymizeConsumerSelection{ID: "identity/password", Contract: material.Contract, RetentionPolicyVersion: material.RetentionPolicyVersion})
	if err != nil || got.Observation != kernel.UserAnonymizePasswordKernelRemaining {
		t.Fatal("a retained first-password "+family+" was reported clear", got.Observation, err)
	}
}

// An aborted reset completion keeps its preparation with no recipient link;
// until terminal erasure and provenance land, it blocks clearance tenant-wide.
func testPasswordUnattributedPreparation(t *testing.T, ctx context.Context, pool *database.Pool, scope kernel.UserAnonymizeCascadeScope, material UserAnonymizeMaterialSelection, sourceCommand []byte) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(id))
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) SELECT $1,tenant_id,'identity.password.reset-complete',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext)
 SELECT $1,tenant_id,'identity.password.reset-complete','aborted',generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,'conflict',result,terminal_at,2,generation,generation,decode(repeat('31',48),'hex') FROM identity.commands WHERE command_id=$2`,
	} {
		if _, err := tx.Exec(ctx, statement, raw, sourceCommand); err != nil {
			t.Fatal("retain an aborted reset completion preparation", err)
		}
	}
	got, err := kernel.ObserveUserAnonymizePasswordKernelResidue(ctx, tx, scope, kernel.UserAnonymizeConsumerSelection{ID: "identity/password", Contract: material.Contract, RetentionPolicyVersion: material.RetentionPolicyVersion})
	if err != nil || got.Observation != kernel.UserAnonymizePasswordKernelClear || !got.Unattributed {
		t.Fatal("an aborted reset completion preparation was not reported as unattributed", got.Observation, got.Unattributed, err)
	}
}

// erasePasswordCompletionResidue erases the genuine signup's native verifier,
// signup output and keyed signup input through their own owners. between runs
// after each erasure but the last.
func erasePasswordCompletionResidue(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, scope kernel.UserAnonymizeCascadeScope, material UserAnonymizeMaterialSelection, between func()) {
	t.Helper()
	repository, err := NewRepository(pool, config.Repository)
	if err != nil {
		t.Fatal(err)
	}
	stage := func(name string, run func(pgx.Tx) error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := run(tx); err != nil {
			t.Fatal("erase "+name, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	stage("native material", func(tx pgx.Tx) error {
		_, err := repository.StageUserAnonymizeMaterialErasure(ctx, tx, scope, material)
		return err
	})
	between()
	stage("signup output", func(tx pgx.Tx) error {
		got, err := kernel.StageUserAnonymizeSignupOutputErasure(ctx, tx, scope, kernel.UserAnonymizeSignupOutputSelection{Contract: material.Contract, RetentionPolicyVersion: material.RetentionPolicyVersion})
		if err == nil && got.Status != kernel.UserAnonymizeSignupOutputStaged {
			return errors.New("signup output was not erased")
		}
		return err
	})
	between()
	inputSelection := kernel.UserAnonymizeSignupInputSelection{Contract: material.Contract, RetentionPolicyVersion: material.RetentionPolicyVersion}
	var custody kernel.UserAnonymizeSignupInputCustody
	stage("signup input observation", func(tx pgx.Tx) error {
		custody, err = kernel.ReadUserAnonymizeSignupInputCustody(ctx, tx, scope, inputSelection)
		return err
	})
	proof, err := service.PrepareUserAnonymizeSignupInputProof(ctx, custody)
	clear(custody.Ciphertext)
	defer clear(proof.Ciphertext)
	if err != nil {
		t.Fatal("seal the signup input proof", err)
	}
	stage("signup input", func(tx pgx.Tx) error {
		got, err := kernel.StageUserAnonymizeSignupInputErasure(ctx, tx, scope, inputSelection, proof)
		if err == nil && got.Status != kernel.UserAnonymizeSignupInputStaged {
			return errors.New("signup input was not erased")
		}
		return err
	})
}
