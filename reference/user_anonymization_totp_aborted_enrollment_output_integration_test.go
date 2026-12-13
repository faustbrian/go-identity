//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestReferencePostgresUserAnonymizationTOTPAbortedEnrollmentOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeReferenceTOTPAbortedEnrollmentOutputs: true,
	}, true)
}

func prepareReferenceNativeAbortedTOTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, target organizationTestHuman, currentPassword string) identity.CommandID {
	t.Helper()
	if len(target.cookies) != 1 {
		t.Fatal("target's ordinary registration cookie unavailable")
	}
	credential := auth.NewBearerCredential(target.cookies[0].Value)
	token, err := session.ParseToken(target.cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: cookie})
	if err != nil || !current.Authenticated {
		t.Fatal("target's ordinary registration session unavailable", err)
	}
	bindings, err := current.Session.Bindings()
	if err != nil || bindings.UserID != target.user {
		t.Fatal("ordinary session does not match the disposable target", err)
	}
	csrf, err := session.ParseCSRFToken(target.csrf)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := primitive.NewSecret([]byte(currentPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Destroy()
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(target.user)},
		Action: "identity.password.verify", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(target.user)},
		Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
	proof, err := verifier.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{
		TenantID: otpTenant, Session: credential, Password: candidate, Caller: caller, Network: "127.0.0.1", Device: "reference-enrollment-device",
		Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.mfa.enable", Audience: "reference-mfa-enable"},
	}, CSRFToken: csrf})
	if err != nil || proof.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native reauthentication did not issue the original enrollment proof", err)
	}
	caller.Request.Action = "identity.mfa.enable"
	return produceReferenceNativeAbortedTOTP(t, ctx, f, features, mfa.EnableRequest{
		TenantID: otpTenant, Session: credential, CSRFToken: csrf, PrimaryProof: bindings.Authentication.Proof, Reauthentication: proof.Proof,
		Caller: caller, Network: "127.0.0.1", FactorPolicy: mfa.FactorPolicy{Method: "totp", RecoveryCodes: 10},
	}, target.user)
}

func proveReferenceTOTPAbortedEnrollmentOutputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult, original identity.CommandID, control referenceNativeEnrollmentRecoveryOrigin) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending ||
		original == "" || control.query.CommandID == "" || original == control.query.CommandID || control.query.UserID != admitted.Binding.UserID {
		t.Fatal("cleanup requires the exact real held admission, denied original and successful enrollment control")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	worker := installReferenceTOTPAbortedEnrollmentCleanup(t, ctx, f, features, scope, original)
	observe := func() referenceNativeAbortedTOTPSnapshot {
		return observeReferenceNativeAbortedTOTP(t, ctx, f.pool.Raw(), scope.TenantID, original)
	}
	before := observe()
	if !before.generated || before.empty || !before.markerColumns || before.marked {
		t.Fatal("native denied enrollment did not retain generated output after rollout")
	}
	controlCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(control.query.CommandID))
	if err != nil || len(controlCommand) != 16 {
		t.Fatal("successful enrollment has no canonical original command ID")
	}
	observeControl := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT encode(sha256(convert_to(jsonb_build_array(to_jsonb(c),to_jsonb(f),to_jsonb(a),
 (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.set_id) FROM identity_mfa.recovery_sets s WHERE s.tenant_id=f.tenant_id AND s.user_id=f.user_id),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY k.set_id,k.code_index) FROM identity_mfa.recovery_codes k
 JOIN identity_mfa.recovery_sets s USING(tenant_id,set_id) WHERE s.tenant_id=f.tenant_id AND s.user_id=f.user_id))::text,'UTF8')),'hex')
 FROM identity.commands c JOIN identity_mfa.totp_factors f
 ON (f.tenant_id,f.created_purpose,f.created_command_id)=(c.tenant_id,c.purpose,c.command_id)
 JOIN identity_mfa.factor_authorities a ON (a.tenant_id,a.user_id)=(f.tenant_id,f.user_id)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND f.user_id=$3 AND c.purpose='identity.mfa.enable' AND c.state='committed'`,
			string(scope.TenantID), controlCommand, string(scope.UserID)).Scan(&digest); err != nil {
			t.Fatal("read only the committed enrollment custody digest", err)
		}
		return digest
	}
	controlBefore := observeControl()
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	if found := verifyReferenceAbortedTOTPDiscovery(t, ctx, worker, scope, original, true); found != "" {
		t.Fatal("held discovery returned an erasure original")
	}
	if result, err := worker.Erase(ctx, scope, original); err != nil || !result.Held || observe() != before {
		t.Fatal("current hold did not preserve the exact denied output", err)
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the disposable target's current hold", err)
	}
	pending.holdVersion++
	discovered := verifyReferenceAbortedTOTPDiscovery(t, ctx, worker, scope, original, false)
	if result, err := worker.Erase(ctx, scope, control.query.CommandID); result != (reference.TOTPAbortedEnrollmentOutputErasureResult{}) || !errors.As(err, new(identity.ConflictError)) || observe() != before {
		t.Fatal("denied-output worker accepted a successful enrollment", err)
	}
	proveReferenceAbortedTOTPCommitRollback(t, ctx, f, worker, scope, discovered)
	if observe() != before {
		t.Fatal("failed commit did not restore original denied output custody")
	}
	want := before
	want.generated, want.empty, want.marked = false, true, true
	want.markerCascade, want.markerGeneration = string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)
	want.outputDigest = before.emptyOutputDigest
	for range 2 {
		if result, err := worker.Erase(ctx, scope, discovered); err != nil || result.Held || observe() != want {
			t.Fatal("committed cleanup or exact retry changed retained denied history", err)
		}
	}
	if observeControl() != controlBefore ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("cleanup changed successful enrollment, acknowledged MFA or changed the original pending admission")
	}
	assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
}

func installReferenceTOTPAbortedEnrollmentCleanup(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) *reference.UserAnonymizationTOTPAbortedEnrollmentOutputWorker {
	t.Helper()
	assertDisabled := func(graph reference.FeatureSet) {
		t.Helper()
		if worker, err := graph.UserAnonymizationTOTPAbortedEnrollmentOutputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("default or retained history exposed cleanup dispatch", err)
		}
	}
	assertDisabled(features)
	stores, active := f.recomposeTOTPAbortedEnrollmentOutputs(reference.TOTPAbortedEnrollmentOutputCleanupConfiguration{Enable: true})
	if err := active.Initialize(ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("selected cleanup must refuse startup before native history", err)
	}
	worker, err := active.UserAnonymizationTOTPAbortedEnrollmentOutputs()
	if err != nil || worker == nil {
		t.Fatal("selected graph failed to supply a worker", err)
	}
	if result, err := worker.Erase(ctx, scope, original); result != (reference.TOTPAbortedEnrollmentOutputErasureResult{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("uninitialized cleanup returned a disposition", err)
	}
	if result, err := worker.Discover(ctx, scope, "", 1); len(result.Originals) != 0 || result.NextAfter != "" || result.More || result.Held || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("uninitialized discovery returned progress", err)
	}
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres"})
	if len(request.Plan.Steps) != 2 || request.Plan.Steps[0].ID != "1_identity_totp_aborted_enrollment_output_disposition" ||
		request.Plan.Steps[1].ID != "2_identity_totp_aborted_enrollment_output_disposition_validate" {
		t.Fatal("managed rollout did not select the two exact native phases")
	}
	request.CommandID = "migration_totp_aborted_enrollment_01"
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("reference-totp-aborted-enrollment-managed-history"))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply the two exact native cleanup phases", err)
	}
	if err := active.Initialize(ctx); err != nil {
		t.Fatal("initialize cleanup after native rollout", err)
	}
	for _, installed := range []bool{false, true} {
		_, retained := f.recomposeTOTPAbortedEnrollmentOutputs(reference.TOTPAbortedEnrollmentOutputCleanupConfiguration{UseInstalledHistory: installed})
		if err := retained.Initialize(ctx); err != nil {
			t.Fatal("retain or verify installed native history without dispatch", err)
		}
		assertDisabled(retained)
	}
	return worker
}

func proveReferenceAbortedTOTPCommitRollback(t *testing.T, ctx context.Context, f liveStores, worker *reference.UserAnonymizationTOTPAbortedEnrollmentOutputWorker, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) {
	t.Helper()
	// This local deferred constraint runs only after the exact write has staged.
	var ddl string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT format($1::text,$2::text,$3::text)`, `
CREATE FUNCTION public.reference_aborted_totp_commit_fixture() RETURNS trigger LANGUAGE plpgsql AS $fn$
 BEGIN RAISE EXCEPTION 'disposable aborted TOTP commit refusal' USING ERRCODE='23514'; END $fn$;
CREATE CONSTRAINT TRIGGER reference_aborted_totp_commit_fixture AFTER UPDATE ON identity.commands
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN (NEW.tenant_id=%L AND translate(rtrim(encode(NEW.command_id,'base64'),'='),'+/','-_')=%L
  AND OLD.totp_aborted_enrollment_output_erased_cascade_id IS NULL AND NEW.totp_aborted_enrollment_output_erased_cascade_id IS NOT NULL)
 EXECUTE FUNCTION public.reference_aborted_totp_commit_fixture();`, string(scope.TenantID), string(original)).Scan(&ddl); err != nil {
		t.Fatal("prepare the disposable deferred commit refusal", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, ddl); err != nil {
		t.Fatal("install the disposable deferred commit refusal", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if _, err := f.pool.Raw().Exec(cleanup, `DROP TRIGGER reference_aborted_totp_commit_fixture ON identity.commands;
 DROP FUNCTION public.reference_aborted_totp_commit_fixture();`); err != nil {
			t.Error("remove the disposable deferred commit refusal", err)
		}
	}()
	if result, err := worker.Erase(ctx, scope, original); result != (reference.TOTPAbortedEnrollmentOutputErasureResult{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("failed cleanup commit returned a disposition", err)
	}
}
