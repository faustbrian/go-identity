//go:build integration

package reference_test

import (
	"context"
	"errors"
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

func TestReferencePostgresUserAnonymizationNativeTOTPEnrollmentOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeTOTPEnrollmentOutput: true,
	}, true)
}

func proveReferenceNativeTOTPEnrollmentOutputSelection(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, config reference.StoreConfiguration, admitted identity.CommandResult, origin referenceNativeEnrollmentRecoveryOrigin) {
	t.Helper()
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_totp_enrollment_output_disposition")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeTOTPEnrollmentOutputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the native output-disposal history after genuine enrollment", err)
	}
	selection := kernel.UserAnonymizeTOTPEnrollmentOutputSelection{
		Contract: config.UserAnonymization.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: config.UserAnonymization.RetentionPolicyVersion,
	}
	proveReferenceNativeTOTPEnrollmentOutputErasure(t, ctx, f, features, admitted, origin,
		func(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) (bool, error) {
			bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			result, err := kernel.StageUserAnonymizeTOTPEnrollmentOutputErasure(bounded, tx, scope, original, selection)
			if err != nil {
				return false, err
			}
			switch result.Status {
			case kernel.UserAnonymizeTOTPEnrollmentOutputHeld:
				return true, nil
			case kernel.UserAnonymizeTOTPEnrollmentOutputStaged:
				return false, nil
			default:
				return false, errors.New("original enrollment output not found by native disposal")
			}
		})
}

// The caller binds erase to the approved typed native output owner. It returns
// held only for that owner's held disposition and rejects unexpected results.
// No public recovery authority, enrollment material or native implementation is
// supplied by this witness. Releasing the fixture hold is permanent here.
func proveReferenceNativeTOTPEnrollmentOutputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult, origin referenceNativeEnrollmentRecoveryOrigin, erase func(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, identity.CommandID) (held bool, err error)) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if erase == nil || admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending ||
		admitted.Binding.UserID == "" || admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) ||
		origin.query.OperationID != "identity.mfa.enable" || origin.query.CommandID == "" || origin.query.RecordID == "" ||
		origin.query.UserID != admitted.Binding.UserID || origin.query.TenantID != admitted.Binding.TenantID {
		t.Fatal("enrollment output witness requires the genuine held admission and that target's original enrollment recovery origin")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	admin := identity.UserID(admitted.Binding.ActorID)
	before := observeReferenceNativeTOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, scope.UserID)
	adminBefore := observeReferenceNativeTOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, admin)
	if before.commandID != origin.query.CommandID || before.factorID != origin.query.RecordID ||
		!before.generated || before.marked || !adminBefore.generated || adminBefore.marked ||
		before.commandID == adminBefore.commandID {
		t.Fatal("target and unrelated administrator lack distinct genuine original enrollment output")
	}
	origin.assertRecovery(t, ctx, features)
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("borrow native enrollment output cleanup transaction")
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	assertCustody := func(q referenceNativeTOTPQuery, want referenceNativeTOTPEnrollmentOutputSnapshot) {
		t.Helper()
		if observeReferenceNativeTOTPEnrollmentOutput(t, ctx, q, scope, scope.UserID) != want ||
			observeReferenceNativeTOTPEnrollmentOutput(t, ctx, q, scope, admin) != adminBefore {
			t.Fatal("enrollment output disposition changed original history or unrelated administrator custody")
		}
		assertReferenceNativeTOTPPending(t, ctx, q, scope)
	}
	for range 2 {
		tx := begin()
		held, err := erase(ctx, tx, scope, origin.query.CommandID)
		if err != nil || !held {
			t.Fatal("current lawful hold did not inhibit original enrollment output disposal")
		}
		assertCustody(tx, before)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit the held enrollment output no-op")
		}
		origin.assertRecovery(t, ctx, features)
		assertCustody(f.pool.Raw(), before)
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pending {
			t.Fatal("held enrollment output retry changed the immutable admission")
		}
	}

	// This is the established disposable fixture's independent hold authority,
	// not a cleanup grant or a substitute for the genuine committed admission.
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the genuine disposable target's current hold")
	}
	pending.holdVersion++
	if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("current hold release changed the original pending admission")
	}
	want := before
	want.generated, want.empty, want.marked, want.exactMarker = false, true, true, true
	want.outputDigest = before.emptyOutputDigest
	tx := begin()
	held, err := erase(ctx, tx, scope, origin.query.CommandID)
	if err != nil || held {
		t.Fatal("released original enrollment output was not staged for disposal")
	}
	assertCustody(tx, want)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("roll back caller-owned enrollment output disposal")
	}
	assertCustody(f.pool.Raw(), before)
	origin.assertRecovery(t, ctx, features)
	if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("rolled-back enrollment output disposal changed pending admission")
	}

	tx = begin()
	held, err = erase(ctx, tx, scope, origin.query.CommandID)
	if err != nil || held {
		t.Fatal("original enrollment output disposal was not repeatable after rollback")
	}
	assertCustody(tx, want)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit only the original target enrollment output disposal")
	}
	assertCustody(f.pool.Raw(), want)
	origin.assertRecovery(t, ctx, features)
	for range 2 {
		tx = begin()
		held, err = erase(ctx, tx, scope, origin.query.CommandID)
		if err != nil || held {
			t.Fatal("exact repeated enrollment output disposal lost its terminal disposition")
		}
		assertCustody(tx, want)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit exact already-disposed enrollment output retry")
		}
		origin.assertRecovery(t, ctx, features)
		assertCustody(f.pool.Raw(), want)
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("enrollment output disposal acknowledged MFA or completed the original pending cascade")
		}
	}
}

type referenceNativeTOTPEnrollmentOutputSnapshot struct {
	commandID                                       identity.CommandID
	factorID                                        string
	retainedDigest, outputDigest, emptyOutputDigest string
	generated, empty, marked, exactMarker           bool
}

func observeReferenceNativeTOTPEnrollmentOutput(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery, scope kernel.UserAnonymizeCascadeScope, user identity.UserID) referenceNativeTOTPEnrollmentOutputSnapshot {
	t.Helper()
	var result referenceNativeTOTPEnrollmentOutputSnapshot
	var committed, supported, markerColumns bool
	// Hash original custody inside PostgreSQL. No generated output, digest of a
	// recovery code, retained input, verifier or provisioning material leaves it.
	// The native owner may change only this output pair and its exact markers.
	err := q.QueryRow(ctx, `SELECT
 translate(rtrim(encode(c.command_id,'base64'),'='),'+/','-_'),t.factor_id,
 c.state='committed' AND c.terminal_class='committed' AND c.purpose='identity.mfa.enable'
 AND t.created_purpose='identity.mfa.enable' AND t.confirmed_at IS NOT NULL AND t.reveal_consumed,
 COALESCE(c.preparation_profile IN (3,4) AND c.command_plan IS NOT NULL
  AND c.preparation_declaration IS NOT NULL AND c.preparation_started_generation IS NOT NULL,false),
 COALESCE(c.preparation_ciphertext IS NOT NULL AND octet_length(c.preparation_ciphertext)>0
  AND c.preparation_ciphertext_generation=c.preparation_started_generation,false),
 c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL,
 to_jsonb(c) ?& ARRAY['totp_enrollment_output_erased_cascade_id','totp_enrollment_output_erased_generation'],
 (to_jsonb(c)->>'totp_enrollment_output_erased_cascade_id') IS NOT NULL
  OR (to_jsonb(c)->>'totp_enrollment_output_erased_generation') IS NOT NULL,
 COALESCE((to_jsonb(c)->>'totp_enrollment_output_erased_cascade_id')=$3
  AND (to_jsonb(c)->>'totp_enrollment_output_erased_generation')=$4,false),
 encode(sha256(convert_to(jsonb_build_array(c.preparation_ciphertext,c.preparation_ciphertext_generation)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(NULL::bytea,NULL::numeric)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
  'totp_enrollment_output_erased_cascade_id','totp_enrollment_output_erased_generation'],
 'input',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM identity.request_key_mappings m
  WHERE m.tenant_id=c.tenant_id AND m.command_id=c.command_id),
 'factor',to_jsonb(t),'authority',to_jsonb(a),
 'recovery_sets',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.set_id) FROM identity_mfa.recovery_sets r
  WHERE r.tenant_id=t.tenant_id AND r.user_id=t.user_id),
 'recovery_codes',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.set_id,k.code_index) FROM identity_mfa.recovery_codes k
  JOIN identity_mfa.recovery_sets r USING(tenant_id,set_id) WHERE r.tenant_id=t.tenant_id AND r.user_id=t.user_id),
 'continuations',(SELECT jsonb_agg(to_jsonb(k) ORDER BY to_jsonb(k)::text) FROM identity_mfa.continuations k
  WHERE k.tenant_id=t.tenant_id AND k.user_id=t.user_id),
 'audit',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(r)) ORDER BY to_jsonb(b)::text)
  FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
  WHERE b.tenant_id=c.tenant_id AND b.command_id=c.command_id),
 'events',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(m)) ORDER BY to_jsonb(b)::text)
  FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id
  WHERE b.tenant_id=c.tenant_id AND b.command_id=c.command_id)
 )::text,'UTF8')),'hex')
 FROM identity_mfa.totp_factors t JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id)
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(t.tenant_id,t.created_purpose,t.created_command_id)
 WHERE t.tenant_id=$1 AND t.user_id=$2
 AND 1=(SELECT count(*) FROM identity_mfa.totp_factors x WHERE x.tenant_id=t.tenant_id AND x.user_id=t.user_id)`,
		string(scope.TenantID), string(user), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(
		&result.commandID, &result.factorID, &committed, &supported, &result.generated, &result.empty,
		&markerColumns, &result.marked, &result.exactMarker, &result.outputDigest, &result.emptyOutputDigest, &result.retainedDigest)
	if err != nil || !committed || !supported || !markerColumns || (!result.generated && !result.empty) ||
		len(result.retainedDigest) != 64 || len(result.outputDigest) != 64 || len(result.emptyOutputDigest) != 64 {
		t.Fatal("genuine original TOTP enrollment lost supported output custody, original history or exact disposal schema")
	}
	return result
}
