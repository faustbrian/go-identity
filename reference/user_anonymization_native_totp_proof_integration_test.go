//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationNativeTOTPProofErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeTOTPProofOrigin: true,
	}, true)
}

type referenceNativeTOTPProofOrigin struct {
	query  identity.RecoveryQuery
	caller authorization.DecisionContext
}

func prepareReferenceNativeTOTPProofOrigin(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, human organizationTestHuman, factor mfa.FactorID, wireCode, origin string) (referenceNativeTOTPProofOrigin, proofauth.ReauthenticationProof) {
	t.Helper()
	return prepareReferenceNativeTOTPProofOriginForPurpose(t, ctx, f, features, human, factor, wireCode, origin, "identity.mfa.recovery-regenerate")
}

func prepareReferenceNativeTOTPProofOriginForPurpose(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, human organizationTestHuman, factor mfa.FactorID, wireCode, origin string, purpose proofauth.Purpose) (referenceNativeTOTPProofOrigin, proofauth.ReauthenticationProof) {
	t.Helper()
	owner, err := features.MFAActiveStepUp()
	if err != nil {
		t.Fatal("selected native TOTP step-up owner unavailable", err)
	}
	code, codeErr := proofauth.NewOneTimeCode(wireCode)
	command, commandErr := identity.NewCommandID()
	csrf, csrfErr := session.ParseCSRFToken(human.csrf)
	if codeErr != nil || commandErr != nil || csrfErr != nil || len(human.cookies) != 1 {
		t.Fatal("original authenticated TOTP step-up inputs unavailable")
	}
	const operation = "identity.mfa.totp-verify"
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(human.user)},
		Action: operation, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(human.user)},
		Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
	out, err := owner.TotpVerify(ctx, mfa.TotpVerifyRequest{
		TenantID: otpTenant, CommandID: command, FactorID: factor, Code: code, Origin: origin, Network: "127.0.0.1", Caller: caller,
		StepUp: &mfa.TOTPAuthenticatedStepUp{Session: bearer.NewBearerCredential(human.cookies[0].Value), CSRFToken: csrf, Purpose: purpose},
	})
	bindings := out.StepUpProof.Bindings()
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || bindings.Proof.ID != proofauth.ProofID(command) ||
		bindings.SessionID != human.sessionID || bindings.Proof.Subject != string(human.user) || bindings.Proof.Method != "totp" ||
		out.Session.Token != (session.Token{}) || out.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("genuine target step-up did not commit only its original factor evidence", err)
	}
	original := referenceNativeTOTPProofOrigin{query: identity.RecoveryQuery{
		TenantID: otpTenant, UserID: human.user, ActorID: identity.ActorID(human.user), ActorKind: authorization.SubjectUser,
		OperationID: operation, CommandID: command, RecordID: string(factor),
	}, caller: caller}
	original.requireSignedMaterial(t, ctx, f)
	original.requireOutcome(t, ctx, owner)
	return original, bindings
}

func (o referenceNativeTOTPProofOrigin) proveDisposal(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, admission identity.CommandResult) {
	t.Helper()
	if admission.Outcome != identity.CommitOutcomeCommitted || admission.UserAnonymize == nil || !admission.UserAnonymize.LegalHold ||
		admission.UserAnonymize.Status != identity.RevocationPending || admission.Binding.TenantID != o.query.TenantID ||
		admission.Binding.UserID != o.query.UserID || admission.Binding.ActorID == o.query.ActorID {
		t.Fatal("retained step-up proof did not belong to the independently admitted held target")
	}
	o.requireSignedMaterial(t, ctx, f)
	owner, err := features.MFAActiveStepUp()
	if err != nil {
		t.Fatal(err)
	}
	o.requireOutcome(t, ctx, owner)
	eraser, source, err := reference.NativeTOTPProofErasureForIntegration(ctx, features)
	if err != nil {
		t.Fatal("select native proof disposal from the original owner", err)
	}
	type snapshot struct {
		material bool
		history  string
	}
	observe := func(q referenceNativeTOTPQuery) snapshot {
		t.Helper()
		var got snapshot
		if err := q.QueryRow(ctx, `SELECT record IS NOT NULL,
 encode(sha256(convert_to((to_jsonb(v)-'record')::text,'UTF8')),'hex')
 FROM identity_mfa.factor_verifications v
 WHERE tenant_id=$1 AND user_id=$2 AND proof_id=$3 AND factor_id=$4`,
			o.query.TenantID, o.query.UserID, o.query.CommandID, o.query.RecordID).Scan(&got.material, &got.history); err != nil || len(got.history) != 64 {
			t.Fatal("observe signed-material presence and original proof history", err)
		}
		return got
	}
	before := observe(f.pool.Raw())
	if !before.material {
		t.Fatal("the genuine original must predate the selected migration")
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	migrationStore, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := migrationStore.ForNamespace("identity_mfa")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil || observe(f.pool.Raw()) != before {
		t.Fatal("native staged migration changed original proof material or history", err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: o.query.TenantID, UserID: o.query.UserID,
		CascadeID: admission.UserAnonymize.CascadeID, Generation: admission.UserAnonymize.Generation}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa", Contract: c.UserAnonymization.ConsumerContracts["identity/mfa"],
		RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion}
	dispose := func(want mfapg.UserAnonymizeTOTPVerificationPageResult, after snapshot, commit bool) {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		page, err := eraser.EraseUserAnonymizeTOTPVerificationPage(ctx, tx, scope, selection, mfapg.UserAnonymizeTOTPVerificationPage{Limit: 1})
		if err != nil || page != want || observe(tx) != after {
			t.Fatal("native proof disposal returned the wrong effect or changed retained history", err)
		}
		if commit {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		} else if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	dispose(mfapg.UserAnonymizeTOTPVerificationPageResult{Held: true}, before, true)
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, scope.TenantID, scope.UserID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release the isolated target's current hold through the fixture authority", err)
	}
	after := snapshot{history: before.history}
	wantPage := mfapg.UserAnonymizeTOTPVerificationPageResult{Examined: 1, Erased: 1, NextProofID: string(o.query.CommandID)}
	dispose(wantPage, after, false)
	if observe(f.pool.Raw()) != before {
		t.Fatal("borrowed transaction did not roll back signed-material disposal")
	}
	dispose(wantPage, after, true)
	dispose(mfapg.UserAnonymizeTOTPVerificationPageResult{Examined: 1, NextProofID: string(o.query.CommandID)}, after, true)
	if observe(f.pool.Raw()) != after {
		t.Fatal("committed native cleanup lost the unchanged retained row")
	}
	proofSource, err := mfapg.NewFactorVerificationSource(f.pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proofSource.Reauthentication(ctx, proofauth.ProofID(o.query.CommandID))
	if !errors.Is(err, proofauth.ErrInvalidProof) || signed.Proof.Proof.ID != "" || len(signed.Signature) != 0 {
		t.Fatal("fresh source did not deny the disposed original without signed material", err)
	}
	o.requireOutcome(t, ctx, owner)
	assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
}

func (o referenceNativeTOTPProofOrigin) requireSignedMaterial(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	source, err := mfapg.NewFactorVerificationSource(f.pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	record, err := source.Reauthentication(ctx, proofauth.ProofID(o.query.CommandID))
	if err != nil || record.Proof.Proof.ID != proofauth.ProofID(o.query.CommandID) ||
		record.Proof.Proof.Subject != string(o.query.UserID) || record.CredentialID != o.query.RecordID {
		t.Fatal("original signed target proof is missing or bound to another subject", err)
	}
}

func (o referenceNativeTOTPProofOrigin) requireOutcome(t *testing.T, ctx context.Context, owner mfa.TOTPCompletionService) {
	t.Helper()
	out, err := owner.RecoverTotpVerify(ctx, o.query, o.caller)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.StepUpProof.Bindings().Proof.ID != "" ||
		out.Session.Token != (session.Token{}) || out.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("original step-up outcome is not committed and credential-free", err)
	}
}
