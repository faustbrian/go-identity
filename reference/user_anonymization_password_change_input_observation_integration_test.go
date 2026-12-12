//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationPasswordChangeInputObservation(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordChangeOutputs: true, anonymizePasswordChangeInputs: true, anonymizePendingStatus: true,
		anonymizePasswordChangeInputObservation: true,
	}, true)
}

func installReferencePasswordChangeInputObservation(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	// Mirror Reference's installed native input predecessor; only the owning
	// source's two new phases run here, under an independent disposable ledger.
	prepared := kernel.RequestKeyPreparationMigrationSource{
		Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 1017}, Version: 1018,
	}
	shared := kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: prepared, Version: 5200, ValidationVersion: 5201}
	input := kernel.UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 5202}
	history, err := (kernel.UserAnonymizePasswordChangeInputObservationMigrationSource{Base: input, Version: 5300, IndexVersion: 5301}).Load(ctx)
	if err != nil || len(history) < 2 {
		t.Fatal("load the owning native input-observation migration source", err)
	}
	suffix := history[len(history)-2:]
	if suffix[0].TransactionMode() != migrations.TransactionModeDefault || suffix[1].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("native input observation lost its separate writer fence and concurrent read index")
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("identity_pw_change_input_observation")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationCheckPrefix(suffix), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install the native writer fence and concurrent retained-input index", err)
	}
}

// Invoke instead of the ordinary output and input proofs: the genuine held
// admission is required initially, and this witness releases its hold once.
// The parent fixture installs the native observation guard and index first.
func proveReferencePasswordChangeInputObservation(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, configured *reference.UserAnonymizationConfiguration, prepared referenceAnonymizationPasswordChangeOutput, admitted identity.CommandResult) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if configured == nil || configured.RetentionPolicyVersion == 0 || admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil ||
		!receipt.LegalHold || receipt.Status != identity.RevocationPending || prepared.original.CommandID == "" ||
		prepared.query.OperationID != "identity.password.change" || prepared.query.TenantID != admitted.Binding.TenantID ||
		prepared.query.UserID != admitted.Binding.UserID || admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) {
		t.Fatal("input observation requires the genuine keyed change, trusted configuration and held pending admission")
	}
	contract, selected := configured.ConsumerContracts["identity/password"]
	if !selected {
		t.Fatal("input observation requires the configured native Password contract")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/password", Contract: contract, RetentionPolicyVersion: configured.RetentionPolicyVersion}
	outputSelection := kernel.UserAnonymizePasswordChangeOutputSelection{Contract: contract, RetentionPolicyVersion: configured.RetentionPolicyVersion}
	inputSelection := kernel.UserAnonymizePasswordChangeInputSelection{Contract: contract, RetentionPolicyVersion: configured.RetentionPolicyVersion}
	assertObservation := func(call context.Context, tx pgx.Tx, want kernel.UserAnonymizePasswordChangeInputObservation) {
		t.Helper()
		if got, err := kernel.ObserveUserAnonymizePasswordChangeInput(call, tx, scope, selection); err != nil || got != want {
			t.Fatal("native input observation did not match transaction-visible retained input", want, got, err)
		}
	}
	observeCommitted := func(want kernel.UserAnonymizePasswordChangeInputObservation) {
		t.Helper()
		withReferencePasswordChangeInputObservationTx(t, ctx, f, func(call context.Context, tx pgx.Tx) {
			assertObservation(call, tx, want)
		})
	}
	before := observeReferencePasswordChangeInputObservationCustody(t, ctx, f, prepared, admitted)
	if !before.inputPresent || before.inputMarked || !before.outputPresent || before.outputMarked {
		t.Fatal("genuine keyed change must retain its independent original input and generated output")
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	withReferencePasswordChangeInputObservationTx(t, ctx, f, func(call context.Context, tx pgx.Tx) {
		assertObservation(call, tx, kernel.UserAnonymizePasswordChangeInputObservationHeld)
		if got, err := kernel.StageUserAnonymizePasswordChangeOutputErasure(call, tx, scope, prepared.original.CommandID, outputSelection); err != nil || got.Status != kernel.UserAnonymizePasswordChangeOutputHeld {
			t.Fatal("held native output staging changed the genuine original", err)
		}
		if got, err := kernel.StageUserAnonymizePasswordChangeInputErasure(call, tx, scope, prepared.original.CommandID, inputSelection); err != nil || got.Status != kernel.UserAnonymizePasswordChangeInputHeld {
			t.Fatal("held native input staging changed the genuine original", err)
		}
		assertObservation(call, tx, kernel.UserAnonymizePasswordChangeInputObservationHeld)
	})
	withReferencePasswordChangeInputObservationTx(t, ctx, f, func(call context.Context, tx pgx.Tx) {
		stale := scope
		stale.Generation++
		if got, err := kernel.ObserveUserAnonymizePasswordChangeInput(call, tx, stale, selection); err == nil || got != 0 {
			t.Fatal("a stale generation disclosed input clearance or presence")
		}
	})
	if observeReferencePasswordChangeInputObservationCustody(t, ctx, f, prepared, admitted) != before ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pending {
		t.Fatal("held observation or staging changed input, output, receipt or pending account custody")
	}
	prepared.assertRecovery(t, ctx, features)
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold AND legal_hold_version=$3::text::numeric`,
		string(scope.TenantID), string(scope.UserID), strconv.FormatUint(receipt.LegalHoldVersion, 10))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the real disposable target's original fixture hold", err)
	}
	pending.holdVersion++
	observeCommitted(kernel.UserAnonymizePasswordChangeInputObservationRemaining)
	withReferencePasswordChangeInputObservationTx(t, ctx, f, func(call context.Context, tx pgx.Tx) {
		if got, err := kernel.StageUserAnonymizePasswordChangeOutputErasure(call, tx, scope, prepared.original.CommandID, outputSelection); err != nil || got.Status != kernel.UserAnonymizePasswordChangeOutputStaged {
			t.Fatal("native output staging did not select the genuine original change", err)
		}
		assertObservation(call, tx, kernel.UserAnonymizePasswordChangeInputObservationRemaining)
		if err := tx.Commit(call); err != nil {
			t.Fatal("commit the genuine original generated-output erasure", err)
		}
	})
	afterOutput := observeReferencePasswordChangeInputObservationCustody(t, ctx, f, prepared, admitted)
	wantOutput := before
	wantOutput.outputPresent, wantOutput.outputMarked = false, true
	wantOutput.outputDigest = afterOutput.outputDigest
	if afterOutput != wantOutput || afterOutput.outputDigest == before.outputDigest {
		t.Fatal("output-only erasure changed original prepared input, receipt or unrelated custody")
	}
	observeCommitted(kernel.UserAnonymizePasswordChangeInputObservationRemaining)
	prepared.assertRecovery(t, ctx, features)
	if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("output erasure or input observation acknowledged Password or changed the pending account")
	}

	withReferencePasswordChangeInputObservationTx(t, ctx, f, func(call context.Context, tx pgx.Tx) {
		assertObservation(call, tx, kernel.UserAnonymizePasswordChangeInputObservationRemaining)
		if got, err := kernel.StageUserAnonymizePasswordChangeInputErasure(call, tx, scope, prepared.original.CommandID, inputSelection); err != nil || got.Status != kernel.UserAnonymizePasswordChangeInputStaged {
			t.Fatal("native input staging did not select the genuine original change", err)
		}
		assertObservation(call, tx, kernel.UserAnonymizePasswordChangeInputObservationClear)
		if err := tx.Rollback(call); err != nil {
			t.Fatal("roll back the genuine original staged input erasure", err)
		}
	})
	observeCommitted(kernel.UserAnonymizePasswordChangeInputObservationRemaining)
	if observeReferencePasswordChangeInputObservationCustody(t, ctx, f, prepared, admitted) != afterOutput ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("rolled-back input erasure persisted clearance or changed original pending custody")
	}
	prepared.assertRecovery(t, ctx, features)
	withReferencePasswordChangeInputObservationTx(t, ctx, f, func(call context.Context, tx pgx.Tx) {
		assertObservation(call, tx, kernel.UserAnonymizePasswordChangeInputObservationRemaining)
		if got, err := kernel.StageUserAnonymizePasswordChangeInputErasure(call, tx, scope, prepared.original.CommandID, inputSelection); err != nil || got.Status != kernel.UserAnonymizePasswordChangeInputStaged {
			t.Fatal("native input restaging did not retain the exact original disposition", err)
		}
		assertObservation(call, tx, kernel.UserAnonymizePasswordChangeInputObservationClear)
		if err := tx.Commit(call); err != nil {
			t.Fatal("commit the genuine original prepared-input erasure", err)
		}
	})
	observeCommitted(kernel.UserAnonymizePasswordChangeInputObservationClear)
	afterInput := observeReferencePasswordChangeInputObservationCustody(t, ctx, f, prepared, admitted)
	wantInput := afterOutput
	wantInput.inputPresent, wantInput.inputMarked = false, true
	wantInput.inputDigest = afterInput.inputDigest
	if afterInput != wantInput || afterInput.inputDigest == afterOutput.inputDigest ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("committed input erasure changed receipt, generated-output disposition or the pending account lifecycle")
	}
	prepared.assertRecovery(t, ctx, features)
}

func withReferencePasswordChangeInputObservationTx(t *testing.T, ctx context.Context, f liveStores, work func(context.Context, pgx.Tx)) {
	t.Helper()
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := f.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal("begin bounded native input-observation transaction", err)
	}
	defer func() {
		cleanup, finish := context.WithTimeout(context.WithoutCancel(call), time.Second)
		defer finish()
		_ = tx.Rollback(cleanup)
	}()
	work(call, tx)
}

type referencePasswordChangeInputObservationSnapshot struct {
	retainedDigest, inputDigest, outputDigest string
	inputPresent, inputMarked                 bool
	outputPresent, outputMarked               bool
}

func observeReferencePasswordChangeInputObservationCustody(t *testing.T, ctx context.Context, f liveStores, prepared referenceAnonymizationPasswordChangeOutput, admitted identity.CommandResult) referencePasswordChangeInputObservationSnapshot {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(prepared.original.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("genuine keyed change command is unavailable")
	}
	marker, err := base64.RawURLEncoding.Strict().DecodeString(string(admitted.Binding.CommandID))
	if err != nil || len(marker) != 16 {
		t.Fatal("genuine anonymization admission command is unavailable")
	}
	var got referencePasswordChangeInputObservationSnapshot
	var committed, preparedInput, replacement bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 j.state='committed' AND j.terminal_class='committed',
 m.request_preparation_identity IS NOT NULL AND octet_length(m.request_preparation_identity)>0,
 r.user_id=$4,
 m.request_preparation_ciphertext IS NOT NULL,
 COALESCE(m.request_preparation_ciphertext IS NULL AND m.request_preparation_erased_by=$5,false),
 j.preparation_ciphertext IS NOT NULL AND j.preparation_ciphertext_generation=j.preparation_started_generation,
 COALESCE(j.preparation_ciphertext IS NULL AND j.preparation_ciphertext_generation IS NULL
  AND j.password_change_output_erased_cascade_id=$7 AND j.password_change_output_erased_generation=$8::text::numeric,false),
 encode(sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','password_change_output_erased_cascade_id','password_change_output_erased_generation'],
 'input',to_jsonb(m)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by'],
 'other_inputs',(SELECT jsonb_agg(to_jsonb(k) ORDER BY to_jsonb(k)::text) FROM identity.request_key_mappings k WHERE k.tenant_id=$1 AND k.command_id<>$2),
 'other_commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id<>$2),
 'kernel_replacement',(SELECT to_jsonb(k) FROM identity.credential_replacements k WHERE k.tenant_id=$1 AND k.command_id=$3),
 'native_replacement',to_jsonb(r),
 'proof',(SELECT to_jsonb(p) FROM identity_password.reauthentication_records p WHERE p.tenant_id=$1 AND p.consumed_command_id=$2),
 'credential_references',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.user_id,c.credential_id) FROM identity.credential_references c WHERE c.tenant_id=$1 AND c.user_id IN ($4,$6)),
 'native_credentials',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.user_id,p.credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1 AND p.user_id IN ($4,$6)),
 'unrelated_user',(SELECT to_jsonb(u) FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$6),
 'audit',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(a),to_jsonb(e)) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a JOIN audit.records e ON e.record_id=a.event_id WHERE a.tenant_id=$1 AND a.command_id=$2),
 'events',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(e)) ORDER BY to_jsonb(b)::text) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id WHERE b.tenant_id=$1 AND b.command_id=$2)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(m.request_preparation_ciphertext,m.request_preparation_erased_by)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(j.preparation_ciphertext,j.preparation_ciphertext_generation,j.password_change_output_erased_cascade_id,j.password_change_output_erased_generation)::text,'UTF8')),'hex')
 FROM identity.commands j
 JOIN identity.request_key_mappings m ON (m.tenant_id,m.route_id,m.command_id)=(j.tenant_id,j.purpose,j.command_id)
 JOIN identity_password.replacements r ON (r.tenant_id,r.purpose,r.command_id)=(j.tenant_id,j.purpose,j.command_id)
 WHERE j.tenant_id=$1 AND j.purpose='identity.password.change' AND j.command_id=$2
 AND m.actor_id=$4 AND m.actor_kind='user' AND m.method='POST'`,
		string(prepared.query.TenantID), command, string(prepared.original.CommandID), string(prepared.query.UserID), marker,
		string(admitted.Binding.ActorID), string(admitted.UserAnonymize.CascadeID), strconv.FormatUint(admitted.UserAnonymize.Generation, 10)).Scan(
		&committed, &preparedInput, &replacement, &got.inputPresent, &got.inputMarked, &got.outputPresent, &got.outputMarked,
		&got.retainedDigest, &got.inputDigest, &got.outputDigest); err != nil || !committed || !preparedInput || !replacement ||
		len(got.retainedDigest) != 64 || len(got.inputDigest) != 64 || len(got.outputDigest) != 64 {
		t.Fatal("genuine change lost committed receipt, native preparation, replacement or protected custody", err)
	}
	return got
}
