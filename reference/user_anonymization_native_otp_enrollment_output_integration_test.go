//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"reflect"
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

func TestReferencePostgresUserAnonymizationNativeOTPEnrollmentOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeOTPEnrollmentOutput: true,
	}, true)
}

func proveReferenceNativeOTPEnrollmentOutputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, config reference.StoreConfiguration, admitted identity.CommandResult, target, sibling referenceNativeEnrollmentRecoveryOrigin) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Binding.TenantID != target.query.TenantID || admitted.Binding.UserID != target.query.UserID ||
		admitted.Binding.UserID != sibling.query.UserID || target.query.CommandID == sibling.query.CommandID {
		t.Fatal("OTP enrollment output witness needs the two distinct originals of the admitted subject")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_otp_enrollment_output_disposition")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeOTPEnrollmentOutputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply OTP output-disposal history after genuine enrollment", err)
	}
	selection := kernel.UserAnonymizeOTPEnrollmentOutputSelection{
		Contract: config.UserAnonymization.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: config.UserAnonymization.RetentionPolicyVersion,
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	before := observeReferenceOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, target)
	siblingBefore := observeReferenceOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, sibling)
	adminID := identity.UserID(admitted.Binding.ActorID)
	adminBefore := observeReferenceNativeTOTPFactorSnapshot(t, ctx, f.pool.Raw(), scope.TenantID, adminID, false)
	if !before.generated || before.marked || !siblingBefore.generated || siblingBefore.marked {
		t.Fatal("genuine target and sibling must retain their own live output")
	}
	assertCustody := func(q referenceNativeTOTPQuery, want referenceOTPEnrollmentOutputSnapshot) {
		t.Helper()
		if observeReferenceOTPEnrollmentOutput(t, ctx, q, scope, target) != want ||
			observeReferenceOTPEnrollmentOutput(t, ctx, q, scope, sibling) != siblingBefore ||
			observeReferenceNativeTOTPFactorSnapshot(t, ctx, q, scope.TenantID, adminID, false) != adminBefore {
			t.Fatal("disposal changed original custody, the sibling OTP output or the administrator's TOTP state")
		}
	}
	assertHistory := func(held bool) {
		t.Helper()
		assertReferenceOTPEnrollmentRecovery(t, ctx, features, target)
		assertReferenceOTPEnrollmentRecovery(t, ctx, features, sibling)
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, held) != pending {
			t.Fatal("OTP enrollment disposal changed or acknowledged the original pending admission")
		}
	}
	stage := func(want kernel.UserAnonymizeOTPEnrollmentOutputStatus) pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("borrow native OTP enrollment output transaction", err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		result, err := kernel.StageUserAnonymizeOTPEnrollmentOutputErasure(bounded, tx, scope, target.query.CommandID, selection)
		if err != nil || result.Status != want {
			t.Fatal("unexpected native OTP enrollment output disposition", result.Status, err)
		}
		return tx
	}
	assertHistory(true)
	tx := stage(kernel.UserAnonymizeOTPEnrollmentOutputHeld)
	assertCustody(tx, before)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit held OTP no-op", err)
	}
	assertHistory(true)
	assertCustody(f.pool.Raw(), before)

	// This fixture, not the cleanup operation, owns and releases the hold.
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release the disposable target's lawful hold", err)
	}
	pending.holdVersion++
	assertHistory(false)
	want := before
	want.generated, want.empty, want.marked, want.exactMarker, want.output = false, true, true, true, ""
	tx = stage(kernel.UserAnonymizeOTPEnrollmentOutputStaged)
	assertCustody(tx, want)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("roll back caller-owned OTP output disposal", err)
	}
	assertCustody(f.pool.Raw(), before)
	assertHistory(false)

	for range 2 {
		tx = stage(kernel.UserAnonymizeOTPEnrollmentOutputStaged)
		assertCustody(tx, want)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit exact OTP output disposal or its terminal replay", err)
		}
		assertCustody(f.pool.Raw(), want)
		assertHistory(false)
	}
}

func assertReferenceOTPEnrollmentRecovery(t *testing.T, ctx context.Context, features reference.FeatureSet, origin referenceNativeEnrollmentRecoveryOrigin) {
	t.Helper()
	query := origin.query
	if query.OperationID != "identity.mfa.enable" || query.CommandID == "" || query.UserID == "" || query.RecordID == "" ||
		query.ActorID != identity.ActorID(query.UserID) {
		t.Fatal("OTP enrollment output must be traced from the genuine original result")
	}
	enroller, err := features.MFAOTPEnrollment()
	if err != nil {
		t.Fatal("genuine OTP enrollment recovery owner unavailable", err)
	}
	recovered, err := enroller.RecoverEnable(ctx, query, origin.caller)
	if err != nil || !reflect.DeepEqual(recovered, origin.original) {
		t.Fatal("original OTP enrollment recovery changed receipt or disclosed output", err)
	}
}

type referenceOTPEnrollmentOutputSnapshot struct {
	history, output                       string
	generated, empty, marked, exactMarker bool
}

func observeReferenceOTPEnrollmentOutput(t *testing.T, ctx context.Context, db referenceNativeTOTPQuery, scope kernel.UserAnonymizeCascadeScope, origin referenceNativeEnrollmentRecoveryOrigin) referenceOTPEnrollmentOutputSnapshot {
	t.Helper()
	query := origin.query
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(query.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("original OTP enrollment command is not canonical")
	}
	var result referenceOTPEnrollmentOutputSnapshot
	var committed bool
	// Hash the retained bytes in PostgreSQL; no sealed output or recovery
	// material leaves storage. Only the exact output pair and markers may change.
	err = db.QueryRow(ctx, `SELECT
 COALESCE(c.preparation_ciphertext IS NOT NULL AND c.preparation_started_generation=c.preparation_ciphertext_generation,false),
 c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL,
 num_nonnulls(c.otp_enrollment_output_erased_cascade_id,c.otp_enrollment_output_erased_generation)>0,
 COALESCE(c.otp_enrollment_output_erased_cascade_id=$5 AND c.otp_enrollment_output_erased_generation::text=$6,false),
 c.state='committed' AND c.terminal_class='committed' AND c.preparation_profile=4
 AND c.preparation_started_generation IS NOT NULL AND c.preparation_declaration IS NOT NULL,
 encode(sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
  'otp_enrollment_output_erased_cascade_id','otp_enrollment_output_erased_generation'],
 'factor',to_jsonb(f),
 'input',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM identity.request_key_mappings m
  WHERE m.tenant_id=c.tenant_id AND m.command_id=c.command_id)
 )::text,'UTF8')),'hex'),
 COALESCE(encode(sha256(c.preparation_ciphertext),'hex'),'')
 FROM identity.commands c
 JOIN identity_mfa.otp_factors f ON (f.tenant_id,f.created_purpose,f.created_command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE c.tenant_id=$1 AND c.purpose='identity.mfa.enable' AND c.command_id=$2 AND f.user_id=$3 AND f.factor_id=$4`,
		query.TenantID, command, query.UserID, query.RecordID, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).
		Scan(&result.generated, &result.empty, &result.marked, &result.exactMarker, &committed, &result.history, &result.output)
	if err != nil || !committed || result.generated == result.empty || len(result.history) != 64 ||
		(result.generated && len(result.output) != 64) || (result.empty && result.output != "") {
		t.Fatal("genuine OTP enrollment lost supported output state or native creation custody", err)
	}
	return result
}
