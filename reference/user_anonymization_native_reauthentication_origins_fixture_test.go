//go:build integration

package reference_test

import (
	"context"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

type referenceNativeReauthenticationOrigin struct {
	query  identity.RecoveryQuery
	caller authorization.DecisionContext
}

// Invoke from the existing registration prepare hook, before its independent
// TOTP-enrollment proof is issued. These extra public verifications leave their
// proofs unconsumed and return only original non-secret historical scope.
func prepareReferenceNativeReauthenticationOrigins(t *testing.T, ctx context.Context, features reference.FeatureSet, human organizationTestHuman, currentPassword string, count uint8) []referenceNativeReauthenticationOrigin {
	t.Helper()
	if count == 0 || count > 2 || human.user == "" || len(human.cookies) != 1 || currentPassword == "" {
		t.Fatal("reauthentication origins require one genuine registered browser and one or two original verifications")
	}
	csrf, err := session.ParseCSRFToken(human.csrf)
	if err != nil {
		t.Fatal("registered browser's original synchronizer unavailable", err)
	}
	owner, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal("selected native cookie password verifier unavailable", err)
	}
	candidate, err := primitive.NewSecret([]byte(currentPassword))
	if err != nil {
		t.Fatal("registered browser's password unavailable", err)
	}
	defer candidate.Destroy()
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(human.user)},
		Action: "identity.password.verify", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(human.user)},
		Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
	origins := make([]referenceNativeReauthenticationOrigin, 0, count)
	for range count {
		issued, err := owner.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{
			TenantID: otpTenant, Session: auth.NewBearerCredential(human.cookies[0].Value), Password: candidate,
			Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.mfa.enable", Audience: "reference-mfa-enable"},
			Caller: caller, Network: "127.0.0.1", Device: "reference-enrollment-device",
		}, CSRFToken: csrf})
		if err != nil || issued.Outcome != identity.CommitOutcomeCommitted || issued.CommandID == "" || issued.Proof.Proof.ID == "" {
			t.Fatal("genuine extra cookie password verification did not commit and issue its original proof", err)
		}
		for _, prior := range origins {
			if prior.query.CommandID == issued.CommandID {
				t.Fatal("independent non-keyed verification reused an earlier command")
			}
		}
		origin := referenceNativeReauthenticationOrigin{query: identity.RecoveryQuery{
			CommandID: issued.CommandID, TenantID: otpTenant, UserID: human.user, ActorID: identity.ActorID(human.user),
			ActorKind: authorization.SubjectUser, OperationID: "identity.password.verify", RecordID: string(issued.CommandID),
		}, caller: caller.Clone()}
		origin.assertRecovery(t, ctx, features)
		origins = append(origins, origin)
	}
	return origins
}

// Recovery retains current result-access authorization. Call before and after
// the separately owned erasure operation; it never resubmits browser custody,
// a password or a proof, and a denied policy must fail instead of being bypassed.
func (o referenceNativeReauthenticationOrigin) assertRecovery(t *testing.T, ctx context.Context, features reference.FeatureSet) {
	t.Helper()
	owner, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal("original cookie verification recovery owner unavailable", err)
	}
	got, err := owner.Recover(ctx, o.query, o.caller)
	if err != nil || got.CommandID != o.query.CommandID || got.Outcome != identity.CommitOutcomeCommitted || got.Proof != (proofauth.ReauthenticationProof{}) {
		t.Fatal("authorized original verification recovery lost its committed outcome or redelivered proof", err)
	}
}
