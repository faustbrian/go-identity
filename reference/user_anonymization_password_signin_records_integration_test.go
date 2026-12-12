//go:build integration

package reference_test

import (
	"context"
	"slices"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresUserAnonymizationPasswordSigninRecords(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordSigninRecords: true, anonymizePendingStatus: true,
	}, true)
}

func activateReferencePasswordSigninRecords(t *testing.T, ctx context.Context, f liveStores, prepare reference.StoreSet, prepared reference.FeatureSet, active reference.StoreSet, activated reference.FeatureSet) {
	t.Helper()
	if err := prepared.Initialize(ctx); err != nil {
		t.Fatal("prepared graph did not initialize with the original signed payload constraint", err)
	}
	if worker, err := prepared.UserAnonymizationPasswordSigninRecords(); err == nil || worker != nil {
		t.Fatal("preparation alone exposed the signed sign-in worker")
	}
	if err := activated.Initialize(ctx); err == nil {
		t.Fatal("selected signed sign-in worker initialized without cutover")
	}
	request := applyRequest(t, ctx, active, []reference.ModuleID{"identity/password/postgres"})
	if len(request.Plan.Steps) != 1 || request.Plan.Steps[0].ID != "77_identity_password_user_anonymize_signin_record_cutover" {
		t.Fatal("post-validation activation did not isolate the signed-payload cutover")
	}
	request.CommandID = "migration_password_signin_cutover_01"
	key, err := identity.NewIdempotencyKey([]byte("password-signin-original-cutover"))
	if err != nil {
		t.Fatal(err)
	}
	request.IdempotencyKey = key
	if result, err := active.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply separately authorized password sign-in cutover fixture", err)
	}
	installReferencePasswordAnonymizationOriginIndex(t, ctx, activated, f.pool, active.UserAnonymizationPasswordSigninRecordOriginMigrationSource,
		reference.UserAnonymizationPasswordSigninRecordIndexNamespace)
	if err := prepare.Close(ctx); err != nil {
		t.Fatal("close superseded signed sign-in preparation graph", err)
	}
}

type referenceSigninRecordObservation struct {
	command             identity.CommandID
	payload, exactMark  bool
	retainedFingerprint string
}

func observeReferenceSigninRecords(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, user identity.UserID) []referenceSigninRecordObservation {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT p.proof_id,p.record IS NOT NULL,
 COALESCE(p.erased_cascade_id=a.cascade_id AND p.erased_generation=a.generation
  AND p.erased_contract_version=m.contract_version AND p.erased_contract_fingerprint=m.contract_fingerprint
  AND p.erased_retention_policy_version=a.retention_policy_version,false),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(j),to_jsonb(p)-ARRAY['record','erased_cascade_id','erased_generation',
 'erased_contract_version','erased_contract_fingerprint','erased_retention_policy_version'])::text,'UTF8')),'hex')
 FROM identity_password.signin_records p
 JOIN identity.commands j USING(tenant_id,purpose,command_id)
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=p.tenant_id AND a.cascade_id=$3 AND a.generation=$4::text::numeric
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation) AND m.consumer_id='identity/password'
 WHERE p.tenant_id=$1 AND p.user_id=$2 AND j.state='committed' ORDER BY p.command_id`, string(scope.TenantID), string(user), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10))
	if err != nil {
		t.Fatal("read only signed-record presence and original retained fingerprints", err)
	}
	defer rows.Close()
	var result []referenceSigninRecordObservation
	for rows.Next() {
		var r referenceSigninRecordObservation
		if err := rows.Scan(&r.command, &r.payload, &r.exactMark, &r.retainedFingerprint); err != nil || len(r.retainedFingerprint) != 64 {
			t.Fatal("cannot observe genuine signed record and original result custody", err)
		}
		result = append(result, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal("finish the signed record observation", err)
	}
	return result
}

func proveReferencePasswordSigninRecordSweep(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending {
		t.Fatal("signed sign-in cleanup requires a genuine held pending admission")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	actor := identity.UserID(admitted.Binding.ActorID)
	worker, err := features.UserAnonymizationPasswordSigninRecords()
	if err != nil {
		t.Fatal("selected Reference signed sign-in worker unavailable", err)
	}
	pending := observeReferencePasswordMaterialAdmission(t, ctx, f, scope, true)
	before := observeReferenceSigninRecords(t, ctx, f, scope, scope.UserID)
	other := observeReferenceSigninRecords(t, ctx, f, scope, actor)
	if len(before) != 2 || !before[0].payload || !before[1].payload || before[0].exactMark || before[1].exactMark || len(other) != 1 || !other[0].payload || other[0].exactMark {
		t.Fatal("the two genuine target sign-ins and unrelated administrator sign-in are required")
	}
	if result, err := worker.Sweep(ctx, scope, "", 1); err != nil || result != (reference.UserAnonymizationPasswordSigninRecordSweepResult{Held: true}) ||
		!slices.Equal(observeReferenceSigninRecords(t, ctx, f, scope, scope.UserID), before) {
		t.Fatal("live hold did not preserve original signed records", err)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("lawfully release only the selected disposable target's hold", err)
	}
	pending.holdVersion++
	var cursor identity.CommandID
	for i, original := range before {
		want := reference.UserAnonymizationPasswordSigninRecordSweepResult{NextAfter: original.command, More: i == 0, Disposed: 1}
		if page, err := worker.Sweep(ctx, scope, cursor, 1); err != nil || page != want {
			t.Fatal("selected worker did not commit the exact ordered signed payload page", err)
		}
		cursor = want.NextAfter
		before[i].payload, before[i].exactMark = false, true
		if !slices.Equal(observeReferenceSigninRecords(t, ctx, f, scope, scope.UserID), before) ||
			!slices.Equal(observeReferenceSigninRecords(t, ctx, f, scope, actor), other) ||
			observeReferencePasswordMaterialAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("signed record cleanup changed independent custody or acknowledged the pending account")
		}
	}
	if result, err := worker.Sweep(ctx, scope, "", 1); err != nil || result != (reference.UserAnonymizationPasswordSigninRecordSweepResult{}) {
		t.Fatal("restart rediscovered an already disposed signed proof", err)
	}
}
