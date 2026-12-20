//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresOTPRecoveryRegeneration(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaOTPEnrollment: true, mfaOTPActive: true, mfaOTPActiveCase: "recovery-regeneration"}, true)
}
func TestReferencePostgresOTPRecoveryRegenerationWrongPurpose(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaOTPEnrollment: true, mfaOTPActive: true, mfaOTPActiveCase: "recovery-regeneration-wrong-purpose"}, true)
}
func TestReferencePostgresOTPRecoveryRegenerationCommitRecovery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaOTPEnrollment: true, mfaOTPActive: true, mfaOTPActiveCase: "recovery-regeneration", completionCommitFault: true}, true)
}

func configureReferenceMFAOTPRegeneration(c *reference.StoreConfiguration) {
	c.MFAOTPEnrollment.ActiveStepUp.Native.AllowedPurposes = []proofauth.Purpose{"identity.mfa.factor-update", "identity.mfa.recovery-regenerate"}
	c.MFAOTPEnrollment.ActiveStepUp.RecoveryRegeneration = &mfapg.RecoveryRegenerationConfig{CodeCount: 10, MaximumAge: time.Minute}
}

func proveReferenceOTPRecoveryRegeneration(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, bearer string, csrf session.CSRFToken, origin string, user identity.UserID, proof proofauth.ReauthenticationProof, previous mfa.OTPAuthenticatedStepUp) {
	t.Helper()
	service, err := features.MFAOTPRecoveryRegeneration()
	if err != nil {
		t.Fatal("selected OTP recovery regeneration unavailable", err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: "identity.mfa.recovery-regenerate", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	id, _ := identity.NewCommandID()
	r := mfa.RecoveryRegenerateRequest{TenantID: otpTenant, CommandID: id, FactorProof: proof.Proof, Session: auth.NewBearerCredential(bearer), CSRFToken: csrf, Caller: caller, Origin: origin, Network: "127.0.0.1"}
	snapshot := func() string {
		t.Helper()
		var value string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(jsonb_build_array(tenant_id,user_id,version,active_factors) ORDER BY tenant_id,user_id) FROM identity_mfa.factor_authorities),
 (SELECT jsonb_agg(jsonb_build_array(proof_id,used_command_id IS NOT NULL,used_purpose) ORDER BY proof_id) FROM identity_mfa.otp_factor_verifications),
 (SELECT jsonb_agg(jsonb_build_array(tenant_id,user_id,set_id,state,row_version) ORDER BY tenant_id,user_id,set_id) FROM identity_mfa.recovery_sets),
 (SELECT count(*) FROM identity_mfa.recovery_codes),
 (SELECT jsonb_agg(jsonb_build_array(tenant_id,user_id,session_id,state,version) ORDER BY tenant_id,user_id,session_id) FROM session_store.sessions),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.mfa.recovery-regenerate')
)::text`).Scan(&value); err != nil {
			t.Fatal("OTP protected state unavailable", err)
		}
		return value
	}
	before := snapshot()
	deny := func(name string, candidate mfa.RecoveryRegenerateRequest, foreign bool) {
		t.Helper()
		candidate.CommandID, _ = identity.NewCommandID()
		out, err := service.RecoveryRegenerate(ctx, candidate)
		for _, code := range out.RecoveryCodes.Codes {
			code.Destroy()
		}
		closed := errors.As(err, new(identity.ForbiddenError)) || foreign && errors.As(err, new(identity.UnavailableError))
		if !closed || out.Outcome == identity.CommitOutcomeCommitted || len(out.RecoveryCodes.Codes) != 0 || snapshot() != before {
			t.Fatal(name, "did not deny without protected effects", err)
		}
	}
	if f.mfaOTPActiveCase == "recovery-regeneration-wrong-purpose" {
		// This is the actual separately signed factor-update OTP proof, not a
		// changed projection pretending to be recovery evidence.
		out, err := service.RecoveryRegenerate(ctx, r)
		for _, code := range out.RecoveryCodes.Codes {
			code.Destroy()
		}
		if err == nil || out.Outcome == identity.CommitOutcomeCommitted || len(out.RecoveryCodes.Codes) != 0 || snapshot() != before {
			t.Fatal("real wrong-purpose OTP proof replaced recovery codes", err)
		}
		return
	}
	foreign := r
	foreign.TenantID = "AAAAAAAAAAAAAAAAAAAAAg"
	foreign.Caller = r.Caller.Clone()
	foreign.Caller.Request.Tenant = authorization.TenantID(foreign.TenantID)
	deny("foreign tenant", foreign, true)
	wrongOrigin := r
	wrongOrigin.Origin = "https://foreign.example.invalid"
	deny("foreign origin", wrongOrigin, false)
	wrongSession := r
	wrongSession.Session, wrongSession.CSRFToken = previous.Session, previous.CSRFToken
	deny("prior enrolled primary session", wrongSession, false)
	var epoch string
	var oldSets int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text,(SELECT count(*) FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2) FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&epoch, &oldSets); err != nil || oldSets < 1 {
		t.Fatal("original OTP recovery set unavailable", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION public.otp_regeneration_fixture_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic regeneration rollback'; END $$; CREATE TRIGGER otp_regeneration_fixture_fail BEFORE INSERT ON public.identity_outbox_bindings FOR EACH ROW EXECUTE FUNCTION public.otp_regeneration_fixture_fail()`); err != nil {
		t.Fatal(err)
	}
	out, err := service.RecoveryRegenerate(ctx, r)
	for _, code := range out.RecoveryCodes.Codes {
		code.Destroy()
	}
	if _, cleanup := f.pool.Raw().Exec(ctx, `DROP TRIGGER otp_regeneration_fixture_fail ON public.identity_outbox_bindings; DROP FUNCTION public.otp_regeneration_fixture_fail()`); cleanup != nil {
		t.Fatal(cleanup)
	}
	if err == nil || out.Outcome != identity.CommitOutcomeNotCommitted || len(out.RecoveryCodes.Codes) != 0 || snapshot() != before {
		t.Fatal("rollback leaked OTP recovery, proof, authority or session effects", out.Outcome, err)
	}
	r.CommandID, _ = identity.NewCommandID()
	if f.completionFault != nil {
		f.completionFault.armed.Store(true)
	}
	out, err = service.RecoveryRegenerate(ctx, r)
	defer func() {
		for _, code := range out.RecoveryCodes.Codes {
			code.Destroy()
		}
	}()
	if f.completionFault != nil {
		if err == nil || out.Outcome != identity.CommitOutcomeUnknown || len(out.RecoveryCodes.Codes) != 0 || !f.completionFault.hit.Load() {
			t.Fatal("unknown OTP replacement disclosed codes or lost uncertainty", out.Outcome, err)
		}
	} else if err != nil || out.Outcome != identity.CommitOutcomeCommitted || len(out.RecoveryCodes.Codes) != 10 {
		t.Fatal("fresh OTP proof did not regenerate full set", out.Outcome, err)
	}
	var active, retired, codes, used, revoked int
	var after string
	raw, _ := base64.RawURLEncoding.DecodeString(string(r.CommandID))
	if err := f.pool.Raw().QueryRow(ctx, `SELECT a.version::text,
 (SELECT count(*) FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2 AND state=2),
 (SELECT count(*) FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2 AND state=3),
 (SELECT count(*) FROM identity_mfa.recovery_codes WHERE tenant_id=$1 AND set_id=$3 AND consumed_command_id IS NULL),
 (SELECT count(*) FROM identity_mfa.otp_factor_verifications WHERE tenant_id=$1 AND user_id=$2 AND used_command_id=$4 AND used_purpose='identity.mfa.recovery-regenerate'),
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2 AND state='revoked')
 FROM identity_mfa.factor_authorities a WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user), string(r.CommandID), raw).Scan(&after, &active, &retired, &codes, &used, &revoked); err != nil || after == epoch || active != 1 || retired != oldSets || codes != 10 || used != 1 || revoked < 1 {
		t.Fatal("OTP whole-set transaction effects diverged", err)
	}
	reader, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, _ := session.ParseToken(bearer)
	credential, _ := session.NewCredential(session.CredentialCookie, token)
	current, err := reader.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || current.Authenticated {
		t.Fatal("OTP regeneration left source session usable", err)
	}
	replay, err := service.RecoveryRegenerate(ctx, r)
	if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || len(replay.RecoveryCodes.Codes) != 0 {
		t.Fatal("OTP replacement retry redelivered codes", err)
	}
	q := identity.RecoveryQuery{TenantID: otpTenant, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: "identity.mfa.recovery-regenerate", CommandID: r.CommandID}
	history, err := service.RecoverRecoveryRegenerate(ctx, q, caller)
	if err != nil || history.Outcome != identity.CommitOutcomeCommitted || len(history.RecoveryCodes.Codes) != 0 {
		t.Fatal("OTP historical recovery lost outcome or revealed codes", err)
	}
}
