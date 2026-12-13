//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationNativeRecoveryRegenerationOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, regeneration: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeRecoveryRegenerationOutput: true,
	}, true)
}

type referenceNativeRecoveryRegenerationOrigin struct {
	query    identity.RecoveryQuery
	caller   authorization.DecisionContext
	original mfa.RecoveryRegenerateResult
}

// Capture only the historical receipt and caller from the existing public
// regeneration producer. Credentials, proof and delivered codes do not become
// inputs to the disposal/recovery witness.
func captureReferenceNativeRecoveryRegenerationOrigin(t *testing.T, ctx context.Context, features reference.FeatureSet, request mfa.RecoveryRegenerateRequest, query identity.RecoveryQuery, original mfa.RecoveryRegenerateResult) referenceNativeRecoveryRegenerationOrigin {
	t.Helper()
	if request.Validate() != nil || query.OperationID != "identity.mfa.recovery-regenerate" ||
		query.TenantID != request.TenantID || query.CommandID != request.CommandID ||
		query.UserID == "" || query.UserID != identity.UserID(request.Caller.Request.Subject.ID) ||
		query.ActorID != identity.ActorID(query.UserID) || query.ActorKind != authorization.SubjectUser ||
		original.CommandID != query.CommandID || original.Outcome != identity.CommitOutcomeCommitted ||
		!reflect.DeepEqual(original.RecoveryCodes, mfa.RevealOnceCodes{}) {
		t.Fatal("regeneration origin requires its genuine committed credential-free historical result")
	}
	if query.RecordID == "" {
		query.RecordID = string(query.UserID)
	}
	if query.RecordID != string(query.UserID) {
		t.Fatal("regeneration recovery record does not identify its original subject")
	}
	origin := referenceNativeRecoveryRegenerationOrigin{query: query, caller: request.Caller.Clone(), original: original}
	origin.assertRecovery(t, ctx, features)
	return origin
}

func (o referenceNativeRecoveryRegenerationOrigin) assertRecovery(t *testing.T, ctx context.Context, features reference.FeatureSet) {
	t.Helper()
	owner, err := features.MFARecoveryRegeneration()
	if err != nil {
		t.Fatal("genuine Reference regeneration recovery owner unavailable", err)
	}
	recovered, err := owner.RecoverRecoveryRegenerate(ctx, o.query, o.caller)
	if err != nil || !reflect.DeepEqual(recovered, o.original) || len(recovered.RecoveryCodes.Codes) != 0 {
		t.Fatal("credential-free regeneration recovery changed its exact receipt or disclosed codes", err)
	}
}

func proveReferenceNativeRecoveryRegenerationOutputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, config reference.StoreConfiguration, admitted identity.CommandResult, origin referenceNativeRecoveryRegenerationOrigin) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold ||
		receipt.Status != identity.RevocationPending || admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) ||
		origin.query.OperationID != "identity.mfa.recovery-regenerate" || origin.query.CommandID == "" ||
		origin.query.TenantID != admitted.Binding.TenantID || origin.query.UserID != admitted.Binding.UserID {
		t.Fatal("regeneration output witness requires the original held admission and the target's genuine regeneration")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_recovery_regeneration_output")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeRecoveryRegenerationOutputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply output-disposal history after genuine committed regeneration", err)
	}
	selection := kernel.UserAnonymizeRecoveryRegenerationOutputSelection{
		Contract: config.UserAnonymization.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: config.UserAnonymization.RetentionPolicyVersion,
	}
	before := observeReferenceNativeRecoveryRegenerationOutput(t, ctx, f.pool.Raw(), scope, origin)
	if !before.generated || before.empty || before.marked || before.exactMarker {
		t.Fatal("genuine original regeneration must retain live generated output before disposal")
	}
	admin := identity.UserID(admitted.Binding.ActorID)
	adminBefore := observeReferenceNativeTOTPFactorSnapshot(t, ctx, f.pool.Raw(), scope.TenantID, admin, false)
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	assertCustody := func(q referenceNativeTOTPQuery, want referenceNativeRecoveryRegenerationOutputSnapshot) {
		t.Helper()
		if observeReferenceNativeRecoveryRegenerationOutput(t, ctx, q, scope, origin) != want ||
			observeReferenceNativeTOTPFactorSnapshot(t, ctx, q, scope.TenantID, admin, false) != adminBefore {
			t.Fatal("regeneration output disposal changed original effects, retained custody or unrelated administrator state")
		}
		assertReferenceNativeTOTPPending(t, ctx, q, scope)
	}
	assertHistory := func(held bool) {
		t.Helper()
		origin.assertRecovery(t, ctx, features)
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, held) != pending {
			t.Fatal("regeneration output disposal changed or acknowledged the original pending admission")
		}
	}
	stage := func(want kernel.UserAnonymizeRecoveryRegenerationOutputStatus) pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("borrow native regeneration output disposal transaction", err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		result, err := kernel.StageUserAnonymizeRecoveryRegenerationOutputErasure(bounded, tx, scope, origin.query.CommandID, selection)
		if err != nil || result.Status != want {
			t.Fatal("unexpected exact native regeneration output disposition", result.Status, err)
		}
		return tx
	}
	assertHistory(true)
	for range 2 {
		tx := stage(kernel.UserAnonymizeRecoveryRegenerationOutputHeld)
		assertCustody(tx, before)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit held regeneration output no-op", err)
		}
		assertCustody(f.pool.Raw(), before)
		assertHistory(true)
	}

	// The disposable fixture independently owns this hold release; disposal
	// itself neither grants nor changes legal-hold authority.
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the original disposable target's lawful hold", err)
	}
	pending.holdVersion++
	assertHistory(false)
	want := before
	want.generated, want.empty, want.marked, want.exactMarker, want.outputDigest = false, true, true, true, ""
	tx := stage(kernel.UserAnonymizeRecoveryRegenerationOutputStaged)
	assertCustody(tx, want)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("roll back caller-owned regeneration output disposal", err)
	}
	assertCustody(f.pool.Raw(), before)
	assertHistory(false)

	// Retry the exact native disposition, not action execution:
	// RecoveryRegenerate has its own credential/intent-bound preparation path.
	for range 2 {
		tx = stage(kernel.UserAnonymizeRecoveryRegenerationOutputStaged)
		assertCustody(tx, want)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit exact regeneration output disposal or terminal disposition replay", err)
		}
		assertCustody(f.pool.Raw(), want)
		assertHistory(false)
	}
	owner, err := features.MFARecoveryRegeneration()
	if err != nil {
		t.Fatal(err)
	}
	shiftedRecord, shiftedActor := origin.query, origin.query
	shiftedRecord.RecordID, shiftedActor.ActorID = string(admin), identity.ActorID(admin)
	for _, shifted := range []identity.RecoveryQuery{shiftedRecord, shiftedActor} {
		denied, err := owner.RecoverRecoveryRegenerate(ctx, shifted, origin.caller)
		if err == nil || denied.Outcome == identity.CommitOutcomeCommitted || len(denied.RecoveryCodes.Codes) != 0 {
			t.Fatal("shifted original regeneration binding received a historical success or codes", err)
		}
		assertCustody(f.pool.Raw(), want)
	}
	assertHistory(false)
	assertCustody(f.pool.Raw(), want)
}

type referenceNativeRecoveryRegenerationOutputSnapshot struct {
	history, outputDigest                 string
	generated, empty, marked, exactMarker bool
}

func observeReferenceNativeRecoveryRegenerationOutput(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery, scope kernel.UserAnonymizeCascadeScope, origin referenceNativeRecoveryRegenerationOrigin) referenceNativeRecoveryRegenerationOutputSnapshot {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(origin.query.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("original regeneration command is not canonical")
	}
	var result referenceNativeRecoveryRegenerationOutputSnapshot
	var committed bool
	// Hash custody in PostgreSQL. No sealed output, signed proof, recovery-code
	// digest, session credential or private result payload leaves storage.
	err = q.QueryRow(ctx, `SELECT
 COALESCE(c.preparation_ciphertext IS NOT NULL AND c.preparation_started_generation=c.preparation_ciphertext_generation,false),
 c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL,
 num_nonnulls(c.recovery_regeneration_output_erased_cascade_id,c.recovery_regeneration_output_erased_generation)>0,
 COALESCE(c.recovery_regeneration_output_erased_cascade_id=$4 AND c.recovery_regeneration_output_erased_generation::text=$5,false),
 c.state='committed' AND c.terminal_class='committed' AND c.preparation_profile=4
 AND c.preparation_started_generation IS NOT NULL AND c.preparation_declaration IS NOT NULL
 AND r.set_id=$6 AND r.state=2 AND r.code_count=10
 AND 1=(SELECT count(*) FROM identity_mfa.recovery_sets s WHERE s.tenant_id=c.tenant_id AND s.user_id=$3 AND s.state=3)
 AND 10=(SELECT count(*) FROM identity_mfa.recovery_codes k WHERE k.tenant_id=r.tenant_id AND k.set_id=r.set_id)
 AND 1=(SELECT count(*) FROM identity_mfa.factor_verifications v WHERE v.tenant_id=c.tenant_id AND v.user_id=$3 AND v.used_command_id=c.command_id AND v.used_purpose=c.purpose)
 AND EXISTS(SELECT 1 FROM session_store.sessions s WHERE s.tenant_id=c.tenant_id AND s.user_id=$3 AND s.state='revoked')
 AND 1=(SELECT count(*) FROM public.identity_outbox_bindings b WHERE b.command_id=c.command_id)
 AND 1=(SELECT count(*) FROM audit.identity_command_bindings b WHERE b.command_id=c.command_id),
 encode(sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
  'recovery_regeneration_output_erased_cascade_id','recovery_regeneration_output_erased_generation'],
 'claim',to_jsonb(cl),
 'input',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM identity.request_key_mappings m WHERE m.tenant_id=c.tenant_id AND m.command_id=c.command_id),
 'sets',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.set_id) FROM identity_mfa.recovery_sets s WHERE s.tenant_id=c.tenant_id AND s.user_id=$3),
 'codes',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.set_id,k.code_index) FROM identity_mfa.recovery_codes k JOIN identity_mfa.recovery_sets s USING(tenant_id,set_id) WHERE s.tenant_id=c.tenant_id AND s.user_id=$3),
 'proofs',(SELECT jsonb_agg(to_jsonb(v) ORDER BY v.proof_id) FROM identity_mfa.factor_verifications v WHERE v.tenant_id=c.tenant_id AND v.user_id=$3),
 'authority',(SELECT to_jsonb(a) FROM identity_mfa.factor_authorities a WHERE a.tenant_id=c.tenant_id AND a.user_id=$3),
 'factor',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.factor_id) FROM identity_mfa.totp_factors f WHERE f.tenant_id=c.tenant_id AND f.user_id=$3),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM session_store.sessions s WHERE s.tenant_id=c.tenant_id AND s.user_id=$3),
 'outbox',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM public.identity_outbox_bindings b WHERE b.command_id=c.command_id),
 'messages',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM public.outbox_messages m WHERE m.metadata->>'identity.command_id'=$6),
 'audit',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM audit.identity_command_bindings b WHERE b.command_id=c.command_id)
 )::text,'UTF8')),'hex'),
 COALESCE(encode(sha256(c.preparation_ciphertext),'hex'),'')
 FROM identity.commands c
 JOIN identity.identity_command_id_claims cl USING(tenant_id,purpose,command_id)
 JOIN identity_mfa.recovery_sets r ON (r.tenant_id,r.created_purpose,r.created_command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE c.tenant_id=$1 AND c.purpose='identity.mfa.recovery-regenerate' AND c.command_id=$2 AND r.user_id=$3`,
		string(scope.TenantID), command, string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(origin.query.CommandID)).
		Scan(&result.generated, &result.empty, &result.marked, &result.exactMarker, &committed, &result.history, &result.outputDigest)
	if err != nil || !committed || result.generated == result.empty || len(result.history) != 64 ||
		(result.generated && len(result.outputDigest) != 64) || (result.empty && result.outputDigest != "") {
		t.Fatal("genuine regeneration lost supported output state or original atomic effects and custody", err)
	}
	return result
}
