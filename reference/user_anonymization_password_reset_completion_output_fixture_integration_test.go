//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"net/url"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	primitive "github.com/faustbrian/go-password/v2"
)

type referenceResetCompletionOutputOriginal struct {
	original       password.ResetCompleteResult
	complete       password.ResetCompleteRequest
	query          identity.RecoveryQuery
	command        []byte
	requestCommand identity.CommandID
}

// Both compatibility and durable witnesses use the same real delivered proof,
// native replacement, one-use/session effects and proof-free recovery path.
func prepareReferenceResetCompletionOutput(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, target organizationTestHuman, origin string, messages <-chan string, key, newPassword string, credentialVersion uint64) referenceResetCompletionOutputOriginal {
	t.Helper()
	reset, err := features.PasswordReset()
	if err != nil {
		t.Fatal("selected native email reset owner unavailable", err)
	}
	requestCommand, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	requestKey, err := identity.NewIdempotencyKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, CorrelationID: string(requestCommand), Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"},
		Action: "identity.password.reset-request", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.reset-request"},
		Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
	request := password.ResetRequestRequest{TenantID: otpTenant, CommandID: requestCommand, Identifier: identifier.Input("reset-output-target@example.invalid"),
		CallbackURL: origin + "/reset", IdempotencyKey: requestKey, Caller: caller, Origin: origin, Network: "127.0.0.1", Device: "reference-reset-completion-output"}
	accepted, err := reset.ResetRequest(ctx, request)
	if err != nil || accepted.Validate() != nil || !accepted.Accepted || accepted.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native reset request did not commit its original acknowledgement", err)
	}
	if replayed, err := reset.ResetRequest(ctx, request); err != nil || replayed != accepted {
		t.Fatal("native reset request did not retain its original acknowledgement", err)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("native reset delivery failed", err)
	}
	var link string
	select {
	case link = <-messages:
	case <-ctx.Done():
		t.Fatal("native reset request did not deliver the target's proof")
	}
	delivered, err := url.Parse(link)
	if err != nil || delivered.Scheme != "https" || delivered.Host != mustResetHost(t, origin) || delivered.Path != "/password/reset" || delivered.Query().Get("token") == "" {
		t.Fatal("native reset proof lost its selected delivery scope")
	}
	proof, err := capability.ParseProof(delivered.Query().Get("token"), capability.DefaultLimits())
	if err != nil {
		t.Fatal("native delivered reset proof malformed")
	}
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	replacement, err := primitive.NewSecret([]byte(newPassword))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replacement.Destroy)
	completionCommand, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = "identity.password.reset-complete"
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(target.user)}
	caller.CorrelationID = string(completionCommand)
	complete := password.ResetCompleteRequest{TenantID: otpTenant, CommandID: completionCommand, Token: proof, NewPassword: replacement,
		Caller: caller, Origin: origin, Network: request.Network, Device: request.Device}
	original, err := reset.ResetComplete(ctx, complete)
	if err != nil || original.Validate() != nil || original.Outcome != identity.CommitOutcomeCommitted || original.CommandID != completionCommand || original.CredentialVersion != credentialVersion || !original.SessionsRevoked {
		t.Fatal("native reset completion did not commit the original target's replacement", err)
	}
	if replayed, err := reset.ResetComplete(ctx, complete); err != nil || replayed != original {
		t.Fatal("native reset completion did not retain its original receipt before erasure", err)
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var record string
	var realEffects bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT r.credential_id,
 (SELECT count(*)=1 FROM session_store.password_resets s WHERE s.tenant_id=r.tenant_id AND s.command_id=r.command_id AND s.user_id=r.user_id)
 AND NOT EXISTS(SELECT 1 FROM session_store.sessions s WHERE s.tenant_id=r.tenant_id AND s.user_id=r.user_id AND s.state='active')
 AND (SELECT count(*)=1 AND bool_and(uses=1) FROM public.capability_identity_one_use p
  WHERE p.tenant_id=r.tenant_id AND p.subject_id=r.user_id AND p.purpose='identity.password.reset-complete' AND p.origin_command_id=$4)
 AND EXISTS(SELECT 1 FROM identity_mfa.factor_authorities m WHERE m.tenant_id=r.tenant_id AND m.user_id=r.user_id AND m.active_factors=0)
 FROM identity_password.replacements r WHERE r.tenant_id=$1 AND r.command_id=$2 AND r.user_id=$3 AND r.purpose='identity.password.reset-complete'`,
		otpTenant, command, string(target.user), string(accepted.CommandID)).Scan(&record, &realEffects); err != nil || !realEffects || record == "" {
		t.Fatal("native completion lacks original one-use, session or no-MFA target custody", err)
	}
	query := identity.RecoveryQuery{CommandID: original.CommandID, TenantID: otpTenant, UserID: target.user,
		ActorID: identity.ActorID(caller.Request.Subject.ID), ActorKind: caller.Request.Subject.Kind, OperationID: "identity.password.reset-complete", RecordID: record}
	if recovered, err := reset.RecoverResetComplete(ctx, query, caller); err != nil || recovered != original {
		t.Fatal("authorized proof-free native reset recovery lost its exact original receipt", err)
	}
	return referenceResetCompletionOutputOriginal{original: original, complete: complete, query: query, command: command, requestCommand: accepted.CommandID}
}
