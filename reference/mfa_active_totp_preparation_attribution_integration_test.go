//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresActiveTOTPPreparationSubjectAtFirstAdmission(t *testing.T) {
	for _, profile := range []struct {
		name     string
		selected bool
	}{
		{name: "default unselected and late opt in cannot backfill"},
		{name: "selected original retains exact native subject", selected: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			witness := &referenceTOTPPreparationAttributionFixture{selected: profile.selected}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, mfaEnrollment: true, activeStepUp: true,
				totpPreparationAttribution: witness,
			}, true)
			if witness.observations != 1 {
				t.Fatal("forward attribution did not observe the genuine enrolled active TOTP original")
			}
		})
	}
}

type referenceTOTPPreparationAttributionContextKey struct{}

type referenceTOTPPreparationAttributionFixture struct {
	selected     bool
	enable       func() reference.FeatureSet
	observations int
}

// The existing real signup/enrollment journey supplies this request. Nothing
// here labels historical input, alters replay counters or decrypts preparation.
func (w *referenceTOTPPreparationAttributionFixture) prove(t *testing.T, ctx context.Context, f liveStores,
	features reference.FeatureSet, request mfa.TotpVerifyRequest, original session.Session, credential session.Credential,
) proofauth.ReauthenticationProof {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	spec, err := original.Bindings()
	if err != nil || spec.UserID == "" || spec.Authentication.Kind == session.AuthenticationAnonymous || request.StepUp == nil ||
		request.TenantID != spec.TenantID || request.Caller.Request.Subject.Kind != authorization.SubjectUser ||
		request.Caller.Request.Subject.ID != authorization.SubjectID(spec.UserID) || w.enable == nil {
		t.Fatal("forward attribution requires the actual enrolled user's protected original session")
	}
	owner, err := features.MFAActiveStepUp()
	if err != nil {
		t.Fatal("native active TOTP owner unavailable")
	}
	commandBytes := func(id identity.CommandID) []byte {
		t.Helper()
		value, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
		if err != nil || len(value) != 16 {
			t.Fatal("invalid native command identity")
		}
		return value
	}
	assertNoDelivery := func(out mfa.TotpVerifyResult) {
		t.Helper()
		if out.StepUpProof.Bindings().Proof.ID != "" || out.Session.Token != (session.Token{}) || out.CSRFToken != (session.CSRFToken{}) {
			t.Fatal("failed or replayed active TOTP call delivered protected material")
		}
	}
	type factorSnapshot struct {
		digest            string
		version, lastStep int64
	}
	factorState := func() factorSnapshot {
		t.Helper()
		var got factorSnapshot
		if err := f.pool.Raw().QueryRow(ctx, `SELECT encode(sha256(convert_to(to_jsonb(f)::text,'UTF8')),'hex'),
 row_version::bigint,COALESCE(last_step,-1)::bigint
 FROM identity_mfa.totp_factors f WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3
 AND state=2 AND confirmed_at IS NOT NULL`,
			string(spec.TenantID), string(spec.UserID), string(request.FactorID)).Scan(&got.digest, &got.version, &got.lastStep); err != nil || len(got.digest) != 64 {
			t.Fatal("read protected native factor state")
		}
		return got
	}
	assertSession := func() {
		t.Helper()
		sessions, err := features.Sessions()
		if err != nil {
			t.Fatal("original session owner unavailable")
		}
		current, err := sessions.Get(ctx, session.GetRequest{TenantID: spec.TenantID, Credential: credential})
		if err != nil || !current.Authenticated {
			t.Fatal("original protected session no longer authenticates")
		}
		got, err := current.Session.Bindings()
		if err != nil || got.SessionID != spec.SessionID || got.Version != spec.Version || got.UserID != spec.UserID ||
			got.FamilyID != spec.FamilyID || got.FamilyVersion != spec.FamilyVersion || got.Authentication != spec.Authentication {
			t.Fatal("active TOTP changed or lost its original protected session")
		}
	}
	type preparation struct {
		subject    string
		hasSubject bool
		digest     string
	}
	read := func(id identity.CommandID, selected bool) preparation {
		t.Helper()
		var got preparation
		var retained, terminal bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(c.mfa_direct_origin_subject_id,''),
 c.mfa_direct_origin_subject_id IS NOT NULL,
 c.preparation_profile=4 AND c.command_plan=c.preparation_declaration
  AND c.preparation_ciphertext IS NOT NULL AND c.preparation_started_generation IS NOT NULL
  AND c.preparation_ciphertext_generation=c.preparation_started_generation,
 COALESCE(c.state='committed' AND c.terminal_class='committed',false),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(c),to_jsonb(k),to_jsonb(v))::text,'UTF8')),'hex')
 FROM identity.commands c JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 JOIN identity_mfa.factor_verifications v USING(tenant_id,purpose,command_id)
 WHERE c.tenant_id=$1 AND c.purpose='identity.mfa.totp-verify' AND c.command_id=$2
 AND v.user_id=$3 AND v.factor_id=$4 AND v.proof_id=$5`,
			string(spec.TenantID), commandBytes(id), string(spec.UserID), string(request.FactorID), string(id)).Scan(&got.subject, &got.hasSubject, &retained, &terminal, &got.digest); err != nil ||
			!retained || !terminal || got.hasSubject != selected || len(got.digest) != 64 ||
			(selected && got.subject != string(spec.UserID)) || (!selected && got.subject != "") {
			t.Fatal("active TOTP preparation did not retain its exact first-admission subject and custody")
		}
		return got
	}

	before := factorState()
	invalid := request
	invalid.StepUp = &mfa.TOTPAuthenticatedStepUp{Session: request.StepUp.Session, Purpose: request.StepUp.Purpose}
	out, err := owner.TotpVerify(ctx, invalid)
	assertNoDelivery(out)
	if err == nil {
		t.Fatal("invalid synchronizer admitted active TOTP")
	}
	var rows int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE command_id=$1`, commandBytes(request.CommandID)).Scan(&rows); err != nil || rows != 0 || factorState() != before {
		t.Fatal("failed native admission wrote command attribution or changed factor replay")
	}
	assertSession()

	out, err = owner.TotpVerify(ctx, request)
	proof := out.StepUpProof.Bindings()
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || proof.Proof.ID != proofauth.ProofID(request.CommandID) ||
		proof.Proof.Subject != string(spec.UserID) || proof.Proof.Tenant != string(spec.TenantID) ||
		proof.Proof.Method != "totp" || proof.Proof.Assurance != proofauth.AssuranceMultiFactor ||
		proof.SessionID != spec.SessionID || proof.SessionVersion != spec.Version || proof.Action != string(request.StepUp.Purpose) ||
		out.Session.Token != (session.Token{}) {
		t.Fatal("real active TOTP did not issue exact original protected factor evidence")
	}
	initial := read(request.CommandID, w.selected)
	after := factorState()
	if after.digest == before.digest || after.version != before.version+1 || after.lastStep <= before.lastStep {
		t.Fatal("real TOTP verification did not advance native factor replay exactly once")
	}
	assertSession()

	checkHistory := func(service mfa.TOTPCompletionService) {
		t.Helper()
		replayed, err := service.TotpVerify(ctx, request)
		assertNoDelivery(replayed)
		if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("original retry lost committed active TOTP outcome")
		}
		query := identity.RecoveryQuery{TenantID: spec.TenantID, UserID: spec.UserID,
			ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser,
			OperationID: "identity.mfa.totp-verify", CommandID: request.CommandID, RecordID: string(request.FactorID)}
		recovered, err := service.RecoverTotpVerify(ctx, query, request.Caller)
		assertNoDelivery(recovered)
		if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("native receipt recovery lost original committed outcome")
		}
		if read(request.CommandID, w.selected) != initial || factorState() != after {
			t.Fatal("retry or recovery rewrote immutable attribution, custody or factor replay")
		}
		assertSession()
	}
	checkHistory(owner)
	foreign := request
	foreign.FactorID = "BwcHBwcHBwcHBwcHBwcHBw"
	out, err = owner.TotpVerify(ctx, foreign)
	assertNoDelivery(out)
	if err == nil || read(request.CommandID, w.selected) != initial || factorState() != after {
		t.Fatal("changed native original acquired or rewrote another factor's attribution")
	}
	if !w.selected {
		selected, err := w.enable().MFAActiveStepUp()
		if err != nil {
			t.Fatal("late opt-in native graph unavailable")
		}
		checkHistory(selected)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands
 WHERE tenant_id=$1 AND purpose<>'identity.mfa.totp-verify' AND mfa_direct_origin_subject_id IS NOT NULL`,
		string(spec.TenantID)).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("active TOTP selection widened attribution to another operation")
	}
	w.observations++
	return proof
}
