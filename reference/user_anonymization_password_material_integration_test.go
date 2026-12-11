//go:build integration

package reference_test

import (
	"context"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresUserAnonymizationPasswordMaterial(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordMaterial: true, anonymizePendingStatus: true,
	}, true)
}

// Releasing the current hold is permanent within this fixture; run this after
// assertions that depend on the admission's original held disposition.
func proveReferencePasswordMaterialErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending ||
		admitted.Binding.UserID == "" || admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) {
		t.Fatal("password material erasure requires the genuine held admission for a distinct target")
	}
	scope := kernel.UserAnonymizeCascadeScope{
		TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation,
	}
	worker, err := features.UserAnonymizationPasswordMaterial()
	if err != nil {
		t.Fatal("selected Reference password material worker unavailable", err)
	}
	targetBefore := observeReferencePasswordMaterial(t, ctx, f, scope.TenantID, scope.UserID)
	actor := identity.UserID(admitted.Binding.ActorID)
	actorBefore := observeReferencePasswordMaterial(t, ctx, f, scope.TenantID, actor)
	if !targetBefore.verifierPresent || targetBefore.marked || !actorBefore.verifierPresent || actorBefore.marked {
		t.Fatal("the genuine target and unrelated administrator must retain their own current password verifiers")
	}
	pendingBefore := observeReferencePasswordMaterialAdmission(t, ctx, f, scope, true)
	for range 2 {
		got, err := worker.Erase(ctx, scope)
		if err != nil || got != (passwordpg.UserAnonymizeMaterialResult{Status: passwordpg.UserAnonymizeMaterialHeld}) {
			t.Fatal("the current lawful hold did not inhibit Reference password material erasure", err)
		}
		if observeReferencePasswordMaterial(t, ctx, f, scope.TenantID, scope.UserID) != targetBefore ||
			observeReferencePasswordMaterial(t, ctx, f, scope.TenantID, actor) != actorBefore ||
			observeReferencePasswordMaterialAdmission(t, ctx, f, scope, true) != pendingBefore {
			t.Fatal("a held retry changed verifier custody, structural identity or pending admission")
		}
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the genuine disposable target's current hold", err)
	}
	pendingReleased := pendingBefore
	pendingReleased.holdVersion++
	if observeReferencePasswordMaterialAdmission(t, ctx, f, scope, false) != pendingReleased {
		t.Fatal("releasing the current hold changed the original pending admission")
	}
	want := passwordpg.UserAnonymizeMaterialResult{
		Status: passwordpg.UserAnonymizeMaterialStaged, CredentialID: targetBefore.credentialID, Version: targetBefore.version,
	}
	if got, err := worker.Erase(ctx, scope); err != nil || got != want {
		t.Fatal("Reference did not commit erasure of the exact current password verifier", err)
	}
	targetAfter := observeReferencePasswordMaterial(t, ctx, f, scope.TenantID, scope.UserID)
	if targetAfter.verifierPresent || !targetAfter.marked || targetAfter.credentialID != targetBefore.credentialID ||
		targetAfter.version != targetBefore.version || targetAfter.retainedDigest != targetBefore.retainedDigest ||
		targetAfter.rowDigest == targetBefore.rowDigest {
		t.Fatal("password erasure did not preserve the exact current credential and its structural reference")
	}
	var exactMarker bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT p.encoded_hash IS NULL
 AND p.erased_cascade_id=a.cascade_id AND p.erased_generation=a.generation
 AND p.erased_contract_version=m.contract_version AND p.erased_contract_fingerprint=m.contract_fingerprint
 AND p.erased_retention_policy_version=a.retention_policy_version
 FROM identity_password.credentials p
 JOIN identity.user_anonymize_cascades a USING(tenant_id,user_id)
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
 WHERE p.tenant_id=$1 AND p.user_id=$2 AND a.cascade_id=$3 AND a.generation=$4::text::numeric
 AND m.consumer_id='identity/password'`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&exactMarker); err != nil || !exactMarker {
		t.Fatal("Reference returned before the exact verifier erasure marker was committed", err)
	}
	if observeReferencePasswordMaterial(t, ctx, f, scope.TenantID, actor) != actorBefore ||
		observeReferencePasswordMaterialAdmission(t, ctx, f, scope, false) != pendingReleased {
		t.Fatal("password erasure changed unrelated verifier custody or completed the original pending admission")
	}
	reopened, err := features.UserAnonymizationPasswordMaterial()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := reopened.Erase(ctx, scope)
		if err != nil || got != want || observeReferencePasswordMaterial(t, ctx, f, scope.TenantID, scope.UserID) != targetAfter {
			t.Fatal("an exact Reference retry lost committed erasure identity or changed terminal verifier custody", err)
		}
		if observeReferencePasswordMaterial(t, ctx, f, scope.TenantID, actor) != actorBefore ||
			observeReferencePasswordMaterialAdmission(t, ctx, f, scope, false) != pendingReleased {
			t.Fatal("password material erasure changed the administrator's verifier, original receipts or pending lifecycle")
		}
	}
}

type referencePasswordMaterialSnapshot struct {
	credentialID              identity.CredentialID
	version                   uint64
	verifierPresent, marked   bool
	retainedDigest, rowDigest string
}

func observeReferencePasswordMaterial(t *testing.T, ctx context.Context, f liveStores, tenant identity.TenantID, user identity.UserID) referencePasswordMaterialSnapshot {
	t.Helper()
	var result referencePasswordMaterialSnapshot
	var structural bool
	// PostgreSQL retains verifier custody: only presence and digests leave it.
	err := f.pool.Raw().QueryRow(ctx, `SELECT p.credential_id,p.version::bigint,
 p.version=c.version AND c.kind=$3 AND c.owner='identity/password',
 p.encoded_hash IS NOT NULL,
 num_nonnulls(p.erased_cascade_id,p.erased_generation,p.erased_contract_version,p.erased_contract_fingerprint,p.erased_retention_policy_version)>0,
 encode(sha256(convert_to(jsonb_build_array(
 to_jsonb(p)-ARRAY['encoded_hash','updated_at','erased_cascade_id','erased_generation','erased_contract_version','erased_contract_fingerprint','erased_retention_policy_version'],
 to_jsonb(c))::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(p),to_jsonb(c))::text,'UTF8')),'hex')
 FROM identity_password.credentials p JOIN identity.credential_references c USING(tenant_id,user_id,credential_id)
 WHERE p.tenant_id=$1 AND p.user_id=$2`, string(tenant), string(user), int16(identity.CredentialPassword)).Scan(
		&result.credentialID, &result.version, &structural, &result.verifierPresent, &result.marked, &result.retainedDigest, &result.rowDigest)
	if err != nil || !structural || result.credentialID == "" || result.version == 0 || len(result.retainedDigest) != 64 || len(result.rowDigest) != 64 {
		t.Fatal("the current password row lost its exact native structural reference", err)
	}
	return result
}

type referencePasswordMaterialAdmissionSnapshot struct {
	retainedDigest string
	holdVersion    uint64
}

func observeReferencePasswordMaterialAdmission(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, held bool) referencePasswordMaterialAdmissionSnapshot {
	t.Helper()
	var result referencePasswordMaterialAdmissionSnapshot
	var pending bool
	err := f.pool.Raw().QueryRow(ctx, `SELECT
 u.status='suspended' AND u.privacy_disposition='anonymization-pending' AND u.legal_hold=$5 AND a.state='pending'
 AND NOT EXISTS(SELECT 1 FROM identity.user_anonymize_consumer_applications p
  WHERE (p.tenant_id,p.cascade_id,p.generation)=(a.tenant_id,a.cascade_id,a.generation)),
 u.legal_hold_version::bigint,
 encode(sha256(convert_to(jsonb_build_object(
 'account',to_jsonb(u)-ARRAY['legal_hold','legal_hold_version'],
 'cascade',to_jsonb(a),
 'consumers',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.ordinal) FROM identity.user_anonymize_consumers m WHERE (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.purpose,c.command_id) FROM identity.commands c WHERE c.tenant_id=a.tenant_id),
 'request_keys',(SELECT jsonb_agg(to_jsonb(k) ORDER BY to_jsonb(k)::text) FROM identity.request_key_mappings k WHERE k.tenant_id=a.tenant_id),
 'audit',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM audit.identity_command_bindings b WHERE b.tenant_id=a.tenant_id AND b.command_id=a.command_key),
 'events',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM public.identity_outbox_bindings b WHERE b.tenant_id=a.tenant_id AND b.command_id=a.command_key)
 )::text,'UTF8')),'hex')
 FROM identity.users u JOIN identity.user_anonymize_cascades a USING(tenant_id,user_id)
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND a.cascade_id=$3 AND a.generation=$4::text::numeric`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), held).Scan(
		&pending, &result.holdVersion, &result.retainedDigest)
	if err != nil || !pending || result.holdVersion == 0 || len(result.retainedDigest) != 64 {
		t.Fatal("password erasure changed the pending account fence or acknowledged a consumer", err)
	}
	return result
}
