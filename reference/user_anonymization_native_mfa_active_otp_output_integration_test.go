//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationNativeMFAOTPActiveOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeOTPEnrollmentOutput: true, mfaOTPActiveCase: "anonymize-active-output",
	}, true)
}

type referenceNativeMFAOTPActiveOutputOrigin struct {
	prior, send, verify identity.RecoveryQuery
	caller              authorization.DecisionContext
	owner               mfa.OTPCompletionService
	verifyRequest       mfa.OtpVerifyRequest
}

// Every original below comes from the same public enrollment-confirmation-
// active-send/verify path as TestReferencePostgresOTPAuthenticatedActionProof.
// The second send replaces the factor's pointer without replacing old custody.
func prepareReferenceNativeMFAOTPActiveOutput(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, target organizationTestHuman, factor mfa.FactorID, origin string, messages <-chan string) referenceNativeMFAOTPActiveOutputOrigin {
	t.Helper()
	owner, err := features.MFAOTPActiveStepUp()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.ParseCSRFToken(target.csrf)
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(target.user)}, Action: "identity.mfa.otp-send", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(target.user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	custody := mfa.OTPAuthenticatedStepUp{Session: auth.NewBearerCredential(target.cookies[0].Value), CSRFToken: csrf, Purpose: "identity.mfa.factor-update"}
	result := referenceNativeMFAOTPActiveOutputOrigin{owner: owner, caller: caller.Clone()}
	query := func(id identity.CommandID, purpose string) identity.RecoveryQuery {
		return identity.RecoveryQuery{CommandID: id, TenantID: otpTenant, UserID: target.user, ActorID: identity.ActorID(target.user), ActorKind: authorization.SubjectUser, OperationID: purpose, RecordID: string(factor)}
	}
	profile, _, err := f.config.MFAOTPEnrollment.ActiveStepUp.Policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	var raw string
	for i, keyText := range []string{"anonymize-active-prior", "anonymize-active-current"} {
		if i > 0 {
			// Respect the selected native resend policy rather than changing storage
			// or clocks to manufacture a second original.
			timer := time.NewTimer(profile.ResendInterval)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				t.Fatal(ctx.Err())
			}
		}
		key, err := identity.NewIdempotencyKey([]byte(keyText))
		if err != nil {
			t.Fatal(err)
		}
		sent, err := owner.OtpSend(ctx, mfa.OtpSendRequest{TenantID: otpTenant, FactorID: factor, Channel: delivery.ChannelEmail, Caller: caller, Origin: origin, Network: "127.0.0.1", IdempotencyKey: key, StepUp: &custody})
		if err != nil || sent.Outcome != identity.CommitOutcomeCommitted || sent.CommandID == "" {
			t.Fatal("genuine active send failed", err)
		}
		if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
			t.Fatal(err)
		}
		select {
		case raw = <-messages:
		case <-ctx.Done():
			t.Fatal("genuine active delivery unavailable")
		}
		if i == 0 {
			result.prior = query(sent.CommandID, "identity.mfa.otp-send")
		} else {
			result.send = query(sent.CommandID, "identity.mfa.otp-send")
		}
	}
	if result.prior.CommandID == result.send.CommandID {
		t.Fatal("second active send did not preserve a distinct original")
	}
	code, err := proofauth.NewOneTimeCode(raw)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	custody.SendCommandID = result.send.CommandID
	caller.Request.Action = "identity.mfa.otp-verify"
	request := mfa.OtpVerifyRequest{TenantID: otpTenant, CommandID: id, FactorID: factor, Code: code, Caller: caller, Origin: origin, Network: "127.0.0.1", StepUp: &custody}
	verified, err := owner.OtpVerify(ctx, request)
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted || verified.StepUpProof.Bindings().Proof.ID != proofauth.ProofID(id) {
		t.Fatal("actual delivered active OTP did not create its original proof", err)
	}
	result.verify = query(id, "identity.mfa.otp-verify")
	result.verifyRequest = request
	return result
}

type referenceNativeMFAOTPActiveOutputSnapshot struct {
	generated, marked bool
	retained          string
}

func observeReferenceNativeMFAOTPActiveOutput(t *testing.T, ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, original identity.RecoveryQuery) referenceNativeMFAOTPActiveOutputSnapshot {
	t.Helper()
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var got referenceNativeMFAOTPActiveOutputSnapshot
	err = q.QueryRow(ctx, `SELECT c.preparation_ciphertext IS NOT NULL AND c.preparation_ciphertext_generation IS NOT NULL,
 to_jsonb(c)->>'otp_active_output_erased_cascade_id' IS NOT NULL,
 encode(sha256(convert_to(jsonb_build_array(
 to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','otp_active_output_erased_cascade_id','otp_active_output_erased_generation'],
 to_jsonb(k),(SELECT jsonb_agg(to_jsonb(r)) FROM identity.request_key_mappings r WHERE r.command_id=c.command_id),
 (SELECT jsonb_agg(to_jsonb(v)) FROM identity_mfa.otp_factor_verifications v WHERE (v.tenant_id,v.purpose,v.command_id)=(c.tenant_id,c.purpose,c.command_id)),
 (SELECT to_jsonb(f) FROM identity_mfa.otp_factors f WHERE f.tenant_id=c.tenant_id AND f.factor_id=$4)
 )::text,'UTF8')),'hex') FROM identity.commands c JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 WHERE c.tenant_id=$1 AND c.purpose=$2 AND c.command_id=$3`, string(original.TenantID), original.OperationID, key, original.RecordID).Scan(&got.generated, &got.marked, &got.retained)
	if err != nil || len(got.retained) != 64 {
		t.Fatal("observe original active OTP metadata", err)
	}
	return got
}

func proveReferenceNativeMFAOTPActiveOutputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, admitted identity.CommandResult, original referenceNativeMFAOTPActiveOutputOrigin) {
	t.Helper()
	if admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold || admitted.Binding.UserID != original.verify.UserID {
		t.Fatal("active output requires exact held admission")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	selection := kernel.UserAnonymizeOTPActiveOutputSelection{Contract: c.UserAnonymization.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_otp_active_output_disposition")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeOTPActiveOutputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install disposition after genuine originals", err)
	}
	before := map[identity.CommandID]referenceNativeMFAOTPActiveOutputSnapshot{}
	originals := []identity.RecoveryQuery{original.send, original.verify, original.prior}
	for _, q := range originals {
		v := observeReferenceNativeMFAOTPActiveOutput(t, ctx, f.pool.Raw(), q)
		if !v.generated || v.marked {
			t.Fatal("genuine active original missing")
		}
		before[q.CommandID] = v
	}
	recoverOriginals := func() {
		t.Helper()
		for _, q := range []identity.RecoveryQuery{original.prior, original.send} {
			caller := original.caller.Clone()
			caller.Request.Action = authorization.Action(q.OperationID)
			out, err := original.owner.RecoverOtpSend(ctx, q, caller)
			want := mfa.OtpSendResult{CommandID: q.CommandID, Outcome: identity.CommitOutcomeCommitted, ChallengeID: string(q.CommandID), DeliveryState: delivery.StateQueued}
			if err != nil || !reflect.DeepEqual(out, want) {
				t.Fatal("active send metadata recovery changed", err)
			}
		}
		caller := original.caller.Clone()
		caller.Request.Action = authorization.Action(original.verify.OperationID)
		out, err := original.owner.RecoverOtpVerify(ctx, original.verify, caller)
		if err != nil || !reflect.DeepEqual(out, mfa.OtpVerifyResult{Outcome: identity.CommitOutcomeCommitted}) {
			t.Fatal("active verify credential-free historical recovery changed", err)
		}
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	apply := func(tx pgx.Tx, q identity.RecoveryQuery, want kernel.UserAnonymizeOTPActiveOutputStatus) {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		got, err := kernel.StageUserAnonymizeOTPActiveOutputErasure(bounded, tx, scope, q.CommandID, selection)
		if err != nil || got.Status != want {
			t.Fatal("active output stage", got.Status, err)
		}
	}
	recoverOriginals()
	tx := begin()
	for _, q := range originals {
		apply(tx, q, kernel.UserAnonymizeOTPActiveOutputHeld)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, q := range originals {
		if observeReferenceNativeMFAOTPActiveOutput(t, ctx, f.pool.Raw(), q) != before[q.CommandID] {
			t.Fatal("held erasure changed original")
		}
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release fixture hold", err)
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	for _, q := range originals {
		disposed := before[q.CommandID]
		disposed.generated = false
		disposed.marked = true
		for _, commit := range []bool{false, true, true} {
			tx := begin()
			apply(tx, q, kernel.UserAnonymizeOTPActiveOutputStaged)
			if observeReferenceNativeMFAOTPActiveOutput(t, ctx, tx, q) != disposed {
				t.Fatal("output disposition changed retained input, receipt or native lineage")
			}
			if q.CommandID != original.prior.CommandID && observeReferenceNativeMFAOTPActiveOutput(t, ctx, tx, original.prior) != before[original.prior.CommandID] {
				t.Fatal("selected erasure consumed older replaced send")
			}
			if commit {
				err = tx.Commit(ctx)
			} else {
				err = tx.Rollback(ctx)
			}
			if err != nil {
				t.Fatal(err)
			}
			want := before[q.CommandID]
			if commit {
				want = disposed
			}
			if observeReferenceNativeMFAOTPActiveOutput(t, ctx, f.pool.Raw(), q) != want {
				t.Fatal("output rollback or retry changed custody")
			}
			recoverOriginals()
			if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
				t.Fatal("per-original output erasure changed or acknowledged the pending cascade")
			}
		}
	}
	// A fresh public verification cannot turn disposed source custody into a
	// proof or an invented committed outcome. Current privacy fences still apply.
	denied := original.verifyRequest
	denied.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := original.owner.OtpVerify(ctx, denied); err == nil || got.Outcome == identity.CommitOutcomeCommitted || got.StepUpProof.Bindings().Proof.ID != "" {
		t.Fatal("disposed source produced new active proof")
	}
}
