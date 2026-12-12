//go:build integration

package reference_test

import (
	"context"
	"slices"
	"strconv"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresUserAnonymizationPasswordMFAPrimaries(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordMFAPrimaries: true, anonymizePendingStatus: true,
	}, true)
}

func activateReferencePasswordMFAPrimaries(t *testing.T, ctx context.Context, f liveStores, prepare reference.StoreSet, prepared reference.FeatureSet, active reference.StoreSet, activated reference.FeatureSet) {
	t.Helper()
	if err := prepared.Initialize(ctx); err != nil {
		t.Fatal("prepared graph did not initialize with the original MFA payload constraint", err)
	}
	if worker, err := prepared.UserAnonymizationPasswordMFAPrimaries(); err == nil || worker != nil {
		t.Fatal("preparation alone exposed the MFA primary worker")
	}
	if err := activated.Initialize(ctx); err == nil {
		t.Fatal("selected MFA primary worker initialized without cutover")
	}
	request := applyRequest(t, ctx, active, []reference.ModuleID{"identity/password/postgres"})
	if len(request.Plan.Steps) != 1 || request.Plan.Steps[0].ID != "82_identity_password_user_anonymize_mfa_primary_record_cutover" {
		t.Fatal("post-validation activation did not isolate the MFA-primary cutover")
	}
	request.CommandID = "migration_password_mfa_primary_cutover_01"
	key, err := identity.NewIdempotencyKey([]byte("password-mfa-primary-original-cutover"))
	if err != nil {
		t.Fatal(err)
	}
	request.IdempotencyKey = key
	if result, err := active.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply separately planned MFA-primary cutover in the fixture", err)
	}
	installReferencePasswordAnonymizationOriginIndex(t, ctx, activated, f.pool, active.UserAnonymizationPasswordMFAPrimaryOriginMigrationSource,
		reference.UserAnonymizationPasswordMFAPrimaryIndexNamespace)
	if err := prepare.Close(ctx); err != nil {
		t.Fatal("close superseded MFA-primary preparation graph", err)
	}
}

func assertReferenceAnonymizedMFAOriginRecovery(t *testing.T, ctx context.Context, features reference.FeatureSet, original referencePasswordMFAAnonymizationOrigin) {
	t.Helper()
	owner, err := features.PasswordSignin()
	if err != nil {
		t.Fatal("native password recovery owner unavailable", err)
	}
	got, err := owner.RecoverSignin(ctx, original.recovery)
	if err != nil || got.Validate() != nil || got.State != auth.SignInStateChallengeRequired || string(got.Challenge.ID) != string(original.challenge) ||
		!got.Challenge.ExpiresAt.Equal(original.expires) || got.Issuance.CommandID != original.command || !got.Issuance.Replayed ||
		got.Challenge.Proof != (capability.Proof{}) || got.SessionID != "" || got.Issuance.Token != (session.Token{}) || got.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("original challenge recovery did not preserve credential-free metadata", err)
	}
}

func observeReferenceMFAPrimaryRecords(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, user identity.UserID) []referenceSigninRecordObservation {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT p.proof_id,p.record IS NOT NULL,
 COALESCE(p.erased_cascade_id=a.cascade_id AND p.erased_generation=a.generation
  AND p.erased_contract_version=m.contract_version AND p.erased_contract_fingerprint=m.contract_fingerprint
  AND p.erased_retention_policy_version=a.retention_policy_version,false),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(j),to_jsonb(c),to_jsonb(p)-ARRAY['record','erased_cascade_id','erased_generation',
 'erased_contract_version','erased_contract_fingerprint','erased_retention_policy_version'])::text,'UTF8')),'hex')
 FROM identity_password.mfa_primary_records p
 JOIN identity.commands j USING(tenant_id,purpose,command_id)
 JOIN identity_mfa.continuations c ON (c.tenant_id,c.origin_purpose,c.origin_command_id)=(p.tenant_id,p.purpose,p.command_id)
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=p.tenant_id AND a.cascade_id=$3 AND a.generation=$4::text::numeric
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation) AND m.consumer_id='identity/password'
 WHERE p.tenant_id=$1 AND p.user_id=$2 AND j.state='committed' ORDER BY p.command_id`, string(scope.TenantID), string(user), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10))
	if err != nil {
		t.Fatal("observe committed primary and retained continuation custody", err)
	}
	defer rows.Close()
	var result []referenceSigninRecordObservation
	for rows.Next() {
		var row referenceSigninRecordObservation
		if err := rows.Scan(&row.command, &row.payload, &row.exactMark, &row.retainedFingerprint); err != nil || len(row.retainedFingerprint) != 64 {
			t.Fatal("could not observe native custody without reading primary payloads", err)
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal("complete native custody observation", err)
	}
	return result
}

func proveReferencePasswordMFAPrimarySweep(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult, original referencePasswordMFAAnonymizationOrigin) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending {
		t.Fatal("MFA-primary cleanup requires a real held pending admission")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	actor := identity.UserID(admitted.Binding.ActorID)
	worker, err := features.UserAnonymizationPasswordMFAPrimaries()
	if err != nil {
		t.Fatal("selected Reference MFA-primary worker unavailable", err)
	}
	pending := observeReferencePasswordMaterialAdmission(t, ctx, f, scope, true)
	before, other := observeReferenceMFAPrimaryRecords(t, ctx, f, scope, scope.UserID), observeReferenceMFAPrimaryRecords(t, ctx, f, scope, actor)
	if len(before) != 2 || !before[0].payload || !before[1].payload || before[0].exactMark || before[1].exactMark ||
		(before[0].command != original.command && before[1].command != original.command) ||
		len(other) != 1 || !other[0].payload || other[0].exactMark {
		t.Fatal("fixture requires two independently committed target primaries and the administrator sibling")
	}
	if page, err := worker.Sweep(ctx, scope, "", 1); err != nil || page != (reference.UserAnonymizationPasswordMFAPrimarySweepResult{Held: true}) ||
		!slices.Equal(observeReferenceMFAPrimaryRecords(t, ctx, f, scope, scope.UserID), before) {
		t.Fatal("current legal hold did not preserve MFA primary custody", err)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the selected disposable target's hold", err)
	}
	pending.holdVersion++
	wrong := scope
	wrong.Generation++
	if page, err := worker.Sweep(ctx, wrong, "", 1); err == nil || page != (reference.UserAnonymizationPasswordMFAPrimarySweepResult{}) {
		t.Fatal("an unadmitted generation succeeded or returned progress")
	}
	var cursor identity.CommandID
	for i, row := range before {
		want := reference.UserAnonymizationPasswordMFAPrimarySweepResult{NextAfter: row.command, More: i == 0, Disposed: 1}
		if page, err := worker.Sweep(ctx, scope, cursor, 1); err != nil || page != want {
			t.Fatal("selected worker did not commit the exact ordered MFA-primary page", err)
		}
		cursor = want.NextAfter
		before[i].payload, before[i].exactMark = false, true
		if !slices.Equal(observeReferenceMFAPrimaryRecords(t, ctx, f, scope, scope.UserID), before) ||
			!slices.Equal(observeReferenceMFAPrimaryRecords(t, ctx, f, scope, actor), other) ||
			observeReferencePasswordMaterialAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("MFA-primary cleanup changed history/sibling custody or acknowledged the pending account")
		}
	}
	if page, err := worker.Sweep(ctx, scope, "", 1); err != nil || page != (reference.UserAnonymizationPasswordMFAPrimarySweepResult{}) {
		t.Fatal("restart rediscovered a disposed MFA primary", err)
	}
	assertReferenceAnonymizedMFAOriginRecovery(t, ctx, features, original)
}
