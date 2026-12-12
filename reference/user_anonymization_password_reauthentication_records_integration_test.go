//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"slices"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresUserAnonymizationPasswordReauthenticationRecords(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordReauthenticationRecords: true, anonymizePendingStatus: true,
	}, true)
}

func activateReferencePasswordReauthenticationRecords(t *testing.T, ctx context.Context, f liveStores, prepare reference.StoreSet, prepared reference.FeatureSet, active reference.StoreSet, activated reference.FeatureSet) {
	t.Helper()
	if err := prepared.Initialize(ctx); err != nil {
		t.Fatal("prepared graph did not initialize with the original reauthentication payload constraint", err)
	}
	if worker, err := prepared.UserAnonymizationPasswordReauthenticationRecords(); err == nil || worker != nil {
		t.Fatal("preparation alone exposed the reauthentication record worker")
	}
	if err := activated.Initialize(ctx); err == nil {
		t.Fatal("selected reauthentication record worker initialized without cutover")
	}
	request := applyRequest(t, ctx, active, []reference.ModuleID{"identity/password/postgres"})
	if len(request.Plan.Steps) != 1 || request.Plan.Steps[0].ID != "87_identity_password_user_anonymize_reauthentication_record_cutover" {
		t.Fatal("post-validation activation did not isolate the reauthentication-payload cutover")
	}
	request.CommandID = "migration_password_reauthentication_cutover_01"
	key, err := identity.NewIdempotencyKey([]byte("password-reauthentication-original-cutover"))
	if err != nil {
		t.Fatal(err)
	}
	request.IdempotencyKey = key
	if result, err := active.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply separately planned reauthentication cutover in the fixture", err)
	}
	installReferencePasswordAnonymizationOriginIndex(t, ctx, activated, f.pool, active.UserAnonymizationPasswordReauthenticationRecordOriginMigrationSource,
		reference.UserAnonymizationPasswordReauthenticationRecordIndexNamespace)
	if err := prepare.Close(ctx); err != nil {
		t.Fatal("close superseded reauthentication preparation graph", err)
	}
}

type referenceReauthenticationRecordObservation struct {
	command                                identity.CommandID
	payload, exactMark                     bool
	retainedFingerprint, recordFingerprint string
}

func observeReferenceReauthenticationRecords(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, user identity.UserID) []referenceReauthenticationRecordObservation {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT p.proof_id,p.record IS NOT NULL,
 COALESCE(p.erased_cascade_id=a.cascade_id AND p.erased_generation=a.generation
  AND p.erased_contract_version=m.contract_version AND p.erased_contract_fingerprint=m.contract_fingerprint
  AND p.erased_retention_policy_version=a.retention_policy_version,false),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(j),to_jsonb(p)-ARRAY['record','erased_cascade_id','erased_generation',
 'erased_contract_version','erased_contract_fingerprint','erased_retention_policy_version'])::text,'UTF8')),'hex'),
 CASE WHEN p.record IS NOT NULL THEN encode(sha256(p.record),'hex') ELSE '' END
 FROM identity_password.reauthentication_records p
 JOIN identity.commands j USING(tenant_id,purpose,command_id)
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=p.tenant_id AND a.cascade_id=$3 AND a.generation=$4::text::numeric
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation) AND m.consumer_id='identity/password'
 WHERE p.tenant_id=$1 AND p.user_id=$2 AND p.purpose='identity.password.verify' AND j.state='committed'
 ORDER BY p.command_id`, string(scope.TenantID), string(user), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10))
	if err != nil {
		t.Fatal("observe original verification metadata without reading signed proof payloads", err)
	}
	defer rows.Close()
	var result []referenceReauthenticationRecordObservation
	var previous []byte
	for rows.Next() {
		var r referenceReauthenticationRecordObservation
		if err := rows.Scan(&r.command, &r.payload, &r.exactMark, &r.retainedFingerprint, &r.recordFingerprint); err != nil ||
			len(r.retainedFingerprint) != 64 || r.payload && len(r.recordFingerprint) != 64 || !r.payload && r.recordFingerprint != "" {
			t.Fatal("cannot observe genuine signed verification presence and immutable history", err)
		}
		binary, err := base64.RawURLEncoding.Strict().DecodeString(string(r.command))
		if err != nil || len(binary) != 16 || previous != nil && bytes.Compare(previous, binary) >= 0 {
			t.Fatal("genuine verification originals lost strict decoded-binary command ordering")
		}
		previous = binary
		result = append(result, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal("finish original reauthentication record observation", err)
	}
	return result
}

func proveReferencePasswordReauthenticationRecordSweep(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult, target, sibling []referenceNativeReauthenticationOrigin) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending ||
		admitted.Binding.UserID == "" || admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) || len(target) != 2 || len(sibling) != 1 {
		t.Fatal("reauthentication cleanup requires a genuine held target, two captured originals and an independent administrator sibling")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	actor := identity.UserID(admitted.Binding.ActorID)
	worker, err := features.UserAnonymizationPasswordReauthenticationRecords()
	if err != nil {
		t.Fatal("selected Reference reauthentication record worker unavailable", err)
	}
	before := observeReferenceReauthenticationRecords(t, ctx, f, scope, scope.UserID)
	other := observeReferenceReauthenticationRecords(t, ctx, f, scope, actor)
	assertReferenceCapturedReauthenticationOrigins(t, ctx, features, before, target, scope.UserID)
	assertReferenceCapturedReauthenticationOrigins(t, ctx, features, other, sibling, actor)
	pending := observeReferencePasswordMaterialAdmission(t, ctx, f, scope, true)
	for range 2 {
		page, err := worker.Sweep(ctx, scope, "", 1)
		if err != nil || page != (reference.UserAnonymizationPasswordReauthenticationRecordSweepResult{Held: true}) ||
			!slices.Equal(observeReferenceReauthenticationRecords(t, ctx, f, scope, scope.UserID), before) ||
			!slices.Equal(observeReferenceReauthenticationRecords(t, ctx, f, scope, actor), other) ||
			observeReferencePasswordMaterialAdmission(t, ctx, f, scope, true) != pending {
			t.Fatal("current hold did not preserve exact target/admin payloads and pending admission", err)
		}
	}
	// This is the established disposable fixture's independent hold authority,
	// not a cleanup grant or a replacement for genuine committed admission.
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the selected disposable target's current hold", err)
	}
	pending.holdVersion++
	if observeReferencePasswordMaterialAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("current hold release changed the original pending account admission")
	}
	var cursor identity.CommandID
	for i, original := range before {
		want := reference.UserAnonymizationPasswordReauthenticationRecordSweepResult{NextAfter: original.command, More: i+1 < len(before), Disposed: 1}
		if page, err := worker.Sweep(ctx, scope, cursor, 1); err != nil || page != want {
			t.Fatal("selected worker did not commit the exact next binary-ordered verification record", err)
		}
		cursor = want.NextAfter
		before[i].payload, before[i].exactMark, before[i].recordFingerprint = false, true, ""
		if !slices.Equal(observeReferenceReauthenticationRecords(t, ctx, f, scope, scope.UserID), before) ||
			!slices.Equal(observeReferenceReauthenticationRecords(t, ctx, f, scope, actor), other) ||
			observeReferencePasswordMaterialAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("verification cleanup changed retained journal/consumption history, independent custody or pending account state")
		}
		for _, origin := range target {
			origin.assertRecovery(t, ctx, features)
		}
		for _, origin := range sibling {
			origin.assertRecovery(t, ctx, features)
		}
	}
	reopened, err := features.UserAnonymizationPasswordReauthenticationRecords()
	if err != nil {
		t.Fatal("reopen the selected original verification record worker", err)
	}
	for _, after := range []identity.CommandID{"", cursor} {
		if page, err := reopened.Sweep(ctx, scope, after, 1); err != nil || page != (reference.UserAnonymizationPasswordReauthenticationRecordSweepResult{}) ||
			!slices.Equal(observeReferenceReauthenticationRecords(t, ctx, f, scope, scope.UserID), before) ||
			!slices.Equal(observeReferenceReauthenticationRecords(t, ctx, f, scope, actor), other) ||
			observeReferencePasswordMaterialAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("restart or drained cursor rediscovered disposed verification records or acknowledged cleanup", err)
		}
	}
}

func assertReferenceCapturedReauthenticationOrigins(t *testing.T, ctx context.Context, features reference.FeatureSet, observed []referenceReauthenticationRecordObservation, originals []referenceNativeReauthenticationOrigin, user identity.UserID) {
	t.Helper()
	if len(observed) < len(originals) {
		t.Fatal("captured genuine verifications are missing from native committed custody")
	}
	for _, row := range observed {
		if !row.payload || row.exactMark {
			t.Fatal("genuine original signed verification was already disposed before the selected sweep")
		}
	}
	for i, original := range originals {
		if original.query.UserID != user || !slices.ContainsFunc(observed, func(row referenceReauthenticationRecordObservation) bool {
			return row.command == original.query.CommandID
		}) {
			t.Fatal("captured original does not belong to this independently committed proof subject")
		}
		for _, earlier := range originals[:i] {
			if earlier.query.CommandID == original.query.CommandID {
				t.Fatal("captured original verification commands are not independent")
			}
		}
		original.assertRecovery(t, ctx, features)
	}
}
