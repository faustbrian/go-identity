//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

type referenceNativeMFAOTPInputOrigin struct {
	query         identity.RecoveryQuery
	caller        authorization.DecisionContext
	user          identity.UserID
	factor        mfa.FactorID
	continuation  mfa.ContinuationID
	sessionID     string
	sessionSchema string
}

// Reuse the native browser producer before admission, retaining no delivery
// credential. Password OTP recovery uses the original anonymous flow, not the
// target-user namespace (PasswordOTPLoginCompletionService.RecoverOtpVerify).
func prepareReferenceNativeMFAOTPInputOrigin(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin, address string, user identity.UserID, factor mfa.FactorID, messages <-chan string) referenceNativeMFAOTPInputOrigin {
	t.Helper()
	if !strings.HasSuffix(address, "@example.invalid") || user == "" || factor == "" || f.config.HTTPMFA == nil || f.config.MFAOTPEnrollment == nil {
		t.Fatal("original OTP input requires a synthetic registered target and its native OTP selection")
	}
	profile, _, err := f.config.MFAOTPEnrollment.Policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	var lastSent time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT max(sent_at[cardinality(sent_at)]) FROM otp_store.send_families WHERE tenant_id=$1`, otpTenant).Scan(&lastSent); err != nil {
		t.Fatal("original target OTP enrollment resend observation", err)
	}
	timer := time.NewTimer(max(0, time.Until(lastSent.Add(profile.ResendInterval))))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("original target OTP login resend window exceeded journey budget")
	}

	var result referenceNativeMFAOTPInputOrigin
	observe := func(command identity.CommandID, flow identity.PreAuthTransactionID, continuation identity.CommandID, current session.Session) {
		binding, err := current.Bindings()
		if err != nil || binding.TenantID != otpTenant || binding.UserID != user || binding.Authentication.Proof.Method != "password" {
			t.Fatal("original OTP-issued session changed its genuine target or password primary", err)
		}
		factorHistory, err := current.MFAAuthentication().Bindings()
		if err != nil || factorHistory.CommandID != command || factorHistory.ContinuationID != continuation || factorHistory.Method != "otp" || factorHistory.FactorID != string(factor) {
			t.Fatal("original OTP-issued session lost its exact completion, continuation or factor", err)
		}
		httpSelection := f.config.HTTPMFA
		query := identity.RecoveryQuery{CommandID: command, TenantID: binding.TenantID, AnonymousFlowID: string(flow),
			ActorID: identity.ActorID(httpSelection.ActorID), ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.mfa.otp-verify"}
		caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(httpSelection.PolicyRevision), Request: authorization.Request{
			Tenant: authorization.TenantID(query.TenantID), Subject: authorization.Subject{Kind: query.ActorKind, ID: authorization.SubjectID(query.ActorID)},
			Action: authorization.Action(query.OperationID), Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(flow)},
		}}
		if caller.Validate() != nil {
			t.Fatal("original OTP recovery caller is malformed")
		}
		result = referenceNativeMFAOTPInputOrigin{query: query, caller: caller, user: user, factor: factor,
			continuation: mfa.ContinuationID(continuation), sessionID: binding.SessionID,
			sessionSchema: f.config.Session.Native.Execution.Repository.Schema}
	}
	proveReferencePasswordOTPHTTPJourney(t, ctx, f, features, workers, client, base, origin, address, factor, messages, mfa.OTPAuthenticatedStepUp{}, nil, observe)
	if result.query.CommandID == "" || result.sessionID == "" {
		t.Fatal("native OTP browser did not produce the original target completion")
	}
	if witness, ok := ctx.Value(referenceMFAOTPNonissuedContextKey{}).(*referenceMFAOTPNonissuedFixture); ok {
		witness.prepare(t, ctx, f, features, workers, client, base, origin, address, user, factor, messages, result)
	}
	return result
}

func assertReferenceNativeMFAOTPInputRecovery(t *testing.T, ctx context.Context, features reference.FeatureSet, original referenceNativeMFAOTPInputOrigin) {
	t.Helper()
	owner, err := features.PasswordOTP()
	if err != nil {
		t.Fatal("original native password OTP recovery owner unavailable", err)
	}
	got, err := owner.RecoverOtpVerify(ctx, original.query, original.caller)
	// passwordOTPReceipt retains only the original command, outcome and replay
	// metadata. Comparing the complete projection also denies credential output.
	want := mfa.OtpVerifyResult{Outcome: identity.CommitOutcomeCommitted, Session: session.IssueResult{
		CommandID: original.query.CommandID, CommitOutcome: identity.CommitOutcomeCommitted, Replayed: true,
	}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("original password OTP completion did not recover its exact credential-free committed receipt", err)
	}
}

type referenceNativeMFAOTPInputSnapshot struct {
	wrapped, declarationIsFinalPlan bool
	cascadeMarked, generationMarked bool
	retainedDigest                  string
}

func observeReferenceNativeMFAOTPInput(t *testing.T, ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, original referenceNativeMFAOTPInputOrigin) referenceNativeMFAOTPInputSnapshot {
	t.Helper()
	if _, err := identity.ParseCommandID(string(original.query.CommandID)); err != nil || original.sessionSchema == "" {
		t.Fatal("original password OTP input observation requires its exact command and native session namespace")
	}
	command, err := base64.RawURLEncoding.DecodeString(string(original.query.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("original password OTP command has no native journal key")
	}
	schema := pgx.Identifier{original.sessionSchema}.Sanitize()
	var got referenceNativeMFAOTPInputSnapshot
	if err := q.QueryRow(ctx, `SELECT
 c.preparation_declaration IS NOT NULL AND c.preparation_declaration<>c.command_plan,
 c.preparation_declaration IS NOT NULL AND c.preparation_declaration=c.command_plan,
 to_jsonb(c)->>'mfa_otp_input_erased_cascade_id' IS NOT NULL,
 to_jsonb(c)->>'mfa_otp_input_erased_generation' IS NOT NULL,
 encode(sha256(convert_to(jsonb_build_object(
  'command',to_jsonb(c)-ARRAY['preparation_declaration','mfa_otp_input_erased_cascade_id','mfa_otp_input_erased_generation'],
  'claim',to_jsonb(k),'continuation',to_jsonb(m),'session',to_jsonb(s),'family',to_jsonb(f)
 )::text,'UTF8')),'hex')
 FROM identity.commands c
 JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 JOIN identity_mfa.continuations m ON m.tenant_id=c.tenant_id AND m.continuation_id=$4 AND m.user_id=$5 AND m.otp_send_factor_id=$6
 JOIN `+schema+`.sessions s ON s.tenant_id=c.tenant_id AND s.session_id=$7 AND s.user_id=m.user_id
 JOIN `+schema+`.families f ON f.tenant_id=s.tenant_id AND f.family_id=s.family_id AND f.user_id=s.user_id
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose=$3`,
		string(original.query.TenantID), command, original.query.OperationID, string(original.continuation), string(original.user), string(original.factor), original.sessionID,
	).Scan(&got.wrapped, &got.declarationIsFinalPlan, &got.cascadeMarked, &got.generationMarked, &got.retainedDigest); err != nil || len(got.retainedDigest) != 64 {
		t.Fatal("observe the exact original OTP declaration disposition and retained native lineage", err)
	}
	return got
}
