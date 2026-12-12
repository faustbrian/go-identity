//go:build integration

package passwordpostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeSignupInputErasureNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize signup input", testUserAnonymizeSignupInputErasure)
}

func testUserAnonymizeSignupInputErasure(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	register := func(request password.SignupRequest) password.SignupResult {
		t.Helper()
		result, err := service.Signup(ctx, request)
		if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Replayed {
			t.Fatal("genuine native signup did not commit its original result", err)
		}
		return result
	}
	request := fresh("erase-signup-input@example.test", 'E')
	original := register(request)
	neutral := register(fresh(string(request.Email), 'F'))
	unrelated := register(fresh("keep-signup-input@example.test", 'G'))
	command := base64Command(t, original.Recovery)
	var subject identity.UserID
	if err := pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.registration_bindings WHERE tenant_id=$1 AND purpose='identity.password.signup' AND command_id=$2`, string(request.TenantID), command).Scan(&subject); err != nil || subject == "" {
		t.Fatal("exact native positive registration is missing", err)
	}
	scope, pin := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: request.TenantID, SubjectID: subject}, command)
	selection := kernel.UserAnonymizeSignupInputSelection{Contract: pin.Contract, RetentionPolicyVersion: pin.RetentionPolicyVersion}
	input := kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 13}, Version: 14}
	shared := kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 506, ValidationVersion: 507}
	prior := kernel.UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 508}
	history, err := (kernel.UserAnonymizeSignupInputMigrationSource{Base: prior, Version: 509}).Load(ctx)
	if err != nil {
		t.Fatal("load the optional signup input-disposition suffix", err)
	}
	output, err := (kernel.UserAnonymizeSignupOutputMigrationSource{Version: 504, ValidationVersion: 505}).Load(ctx)
	if err != nil {
		t.Fatal("load the unchanged signup output-disposition suffix", err)
	}
	for _, migration := range append(output, history...) {
		if migration.Version() >= 504 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install the optional native disposition schema", err)
			}
		}
	}
	read := func(result password.SignupResult) userAnonymizeSignupOutputSnapshot {
		t.Helper()
		return readUserAnonymizeSignupOutputSnapshot(t, ctx, pool, request.TenantID, base64Command(t, result.Recovery))
	}
	before, neutralBefore, unrelatedBefore := read(original), read(neutral), read(unrelated)
	if !before.generated || !before.requestInput || before.deliveries != 1 || neutralBefore.deliveries != 0 || !unrelatedBefore.requestInput {
		t.Fatal("the genuine signup inputs and independent owners were not established")
	}
	observe := func() kernel.UserAnonymizeSignupInputCustody {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin bounded signup input observation", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		out, err := kernel.ReadUserAnonymizeSignupInputCustody(ctx, tx, scope, selection)
		if err != nil {
			t.Fatal("observe the exact original native signup input", err)
		}
		return out
	}
	stage := func(scope kernel.UserAnonymizeCascadeScope, proof kernel.UserAnonymizeSignupInputProof, commit bool) (kernel.UserAnonymizeSignupInputResult, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin exact signup input disposition", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		out, err := kernel.StageUserAnonymizeSignupInputErasure(ctx, tx, scope, selection, proof)
		if err == nil && commit {
			err = tx.Commit(ctx)
		}
		return out, err
	}
	held := observe()
	if held.Status != kernel.UserAnonymizeSignupInputHeld || len(held.Ciphertext) != 0 {
		t.Fatal("a live hold exposed retained signup input")
	}
	if result, err := stage(scope, kernel.UserAnonymizeSignupInputProof{}, true); err != nil || result.Status != kernel.UserAnonymizeSignupInputHeld || read(original) != before {
		t.Fatal("a live hold changed retained signup custody", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the fixture's lawful hold", err)
	}
	custody := observe()
	defer clear(custody.Ciphertext)
	if custody.Status != kernel.UserAnonymizeSignupInputRetained || len(custody.Ciphertext) == 0 {
		t.Fatal("exact unheld original signup input is missing")
	}
	proof, err := service.PrepareUserAnonymizeSignupInputProof(ctx, custody)
	defer clear(proof.Ciphertext)
	clear(custody.Ciphertext)
	if err != nil || len(proof.Ciphertext) == 0 {
		t.Fatal("seal historical proof outside the admission transaction", err)
	}
	observeChangedHold := func() (kernel.UserAnonymizeSignupInputResult, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin isolated changed-hold check", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
			t.Fatal("set the fixture's isolated changed hold", err)
		}
		return kernel.StageUserAnonymizeSignupInputErasure(ctx, tx, scope, selection, proof)
	}
	if got, err := observeChangedHold(); !errors.As(err, new(identity.ConflictError)) || got != (kernel.UserAnonymizeSignupInputResult{}) || read(original) != before {
		t.Fatal("a changed hold version did not fence the prepared erasure", err)
	}
	wrong := proof
	wrong.SourceDigest[0]++
	if _, err := stage(scope, wrong, true); err == nil || read(original) != before {
		t.Fatal("mismatched source digest erased the original", err)
	}
	if _, err := stage(scope, kernel.UserAnonymizeSignupInputProof{}, true); err == nil || read(original) != before {
		t.Fatal("missing proof erased the original", err)
	}
	if staged, err := stage(scope, proof, false); err != nil || staged.Status != kernel.UserAnonymizeSignupInputStaged || read(original) != before {
		t.Fatal("rollback did not restore original input and remove the staged proof", err)
	}
	committed, err := stage(scope, proof, true)
	if err != nil || committed.Status != kernel.UserAnonymizeSignupInputStaged {
		t.Fatal("unheld exact original disposal failed", err)
	}
	after := read(original)
	want := before
	want.inputDigest, want.requestInput = after.inputDigest, false
	if after != want || after.inputDigest == before.inputDigest {
		t.Fatal("input disposition changed non-input history or did not erase the retained source")
	}
	if got, err := stage(scope, kernel.UserAnonymizeSignupInputProof{}, true); err != nil || got != committed || read(original) != after {
		t.Fatal("exact disposition retry needed the erased source or changed the record", err)
	}
	preauth := pgx.Identifier{config.Session.Schema, "preauth_transactions"}.Sanitize()
	if tag, err := pool.Raw().Exec(ctx, `DELETE FROM `+preauth+` WHERE tenant_id=$1 AND flow_id=$2`, string(request.TenantID), string(request.PreAuthID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("remove only the original preauth fixture row", err)
	}
	restarted, err := NewSignupService(pool, config, keys)
	if err != nil {
		t.Fatal("restart native signup owner", err)
	}
	if got, err := restarted.Signup(ctx, request); err != nil || got.Validate() != nil || !got.Replayed || got.Recovery != original.Recovery || got.Outcome != original.Outcome || got.VerificationRequired != original.VerificationRequired {
		t.Fatal("exact initiating-key retry did not retain the original signup acknowledgement", err)
	}
	changed := request
	changed.Device = "another-original-intent"
	if _, err := restarted.Signup(ctx, changed); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("changed intent with the original initiating key was not a conflict", err)
	}
	recovery := password.SignupRecoveryRequest{Recovery: original.Recovery, Cookie: request.Cookie, Caller: request.Caller, Origin: request.Origin, Network: request.Network, Device: request.Device}
	if got, err := restarted.RecoverSignup(ctx, recovery); err != nil || got.Validate() != nil || got.Outcome != original.Outcome || got.Recovery != original.Recovery || !got.Replayed || got.VerificationRequired != original.VerificationRequired {
		t.Fatal("authorized original recovery changed after erasure and flow purge", err)
	}
	wrongBrowser := recovery
	wrongBrowser.Cookie = auth.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if result, err := restarted.RecoverSignup(ctx, wrongBrowser); !reflect.DeepEqual(result, password.SignupResult{}) || !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("a foreign browser acquired disposed signup history", err)
	}
	if read(original) != after || read(neutral) != neutralBefore || read(unrelated) != unrelatedBefore {
		t.Fatal("disposition or recovery altered unrelated custody or original effects")
	}
}
