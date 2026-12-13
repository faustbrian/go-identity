//go:build integration

package reference_test

import (
	"context"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

type referenceNativeTOTPReplacementOutputWitness func(*testing.T, context.Context, liveStores, reference.StoreConfiguration, identity.CommandResult, identity.CommandID, func(context.Context) (mfa.FactorUpdateResult, error))

func prepareReferenceTOTPReplacementOutputOrigin(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, human organizationTestHuman, factor mfa.FactorID, code, origin string) (identity.CommandID, func(context.Context) (mfa.FactorUpdateResult, error)) {
	t.Helper()
	const action = "identity.mfa.factor-update"
	if len(human.cookies) != 1 {
		t.Fatal("original MFA cookie unavailable")
	}
	token, tokenErr := session.ParseToken(human.cookies[0].Value)
	credential, credentialErr := session.NewCredential(session.CredentialCookie, token)
	csrf, csrfErr := session.ParseCSRFToken(human.csrf)
	key, keyErr := identity.NewIdempotencyKey([]byte("reference-anonymization-totp-replacement"))
	if tokenErr != nil || credentialErr != nil || csrfErr != nil || keyErr != nil {
		t.Fatal("original MFA session or replacement request key unavailable")
	}
	_, proof := prepareReferenceNativeTOTPProofOriginForPurpose(t, ctx, f, features, human, factor, code, origin, action)
	listing, err := features.MFAListing()
	if err != nil {
		t.Fatal("replacement fixture requires genuine factor listing", err)
	}
	page, err := listing.List(ctx, mfa.ListRequest{
		TenantID: otpTenant, Credential: credential, CorrelationID: "reference-anonymization-totp-replacement",
	})
	if err != nil || len(page.Factors) != 1 || page.Factors[0].ID != factor || page.Factors[0].State != mfa.FactorActive {
		t.Fatal("replacement fixture did not observe the original active TOTP factor", err)
	}
	owner, err := features.MFAFactorManagement()
	if err != nil {
		t.Fatal("replacement fixture requires the native factor owner", err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(human.user)},
		Action: action, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(human.user)},
		Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
	out, err := owner.FactorUpdate(ctx, mfa.FactorUpdateRequest{
		TenantID: otpTenant, FactorID: factor, Action: mfa.Replace, ExpectedVersion: page.Factors[0].Version, FactorProof: proof.Proof,
		Session: auth.NewBearerCredential(human.cookies[0].Value), CSRFToken: csrf, Caller: caller, Origin: origin, Network: "127.0.0.1", IdempotencyKey: key,
	})
	if out.Replacement != nil {
		defer func() {
			for _, code := range out.Replacement.RecoveryMaterial.Codes {
				code.Destroy()
			}
		}()
	}
	if err != nil || out.CommandID == "" || out.Outcome != identity.CommitOutcomeCommitted || out.Factor.ID == "" ||
		out.Factor.ID == factor || out.Factor.State != mfa.FactorPending || out.Replacement == nil || len(out.Replacement.RecoveryMaterial.Codes) == 0 {
		t.Fatal("genuine replacement did not retain a distinct original generated output", out.Outcome, err)
	}
	original := out.CommandID
	query := identity.RecoveryQuery{
		TenantID: otpTenant, UserID: human.user, ActorID: identity.ActorID(human.user), ActorKind: authorization.SubjectUser,
		OperationID: action, CommandID: original,
	}
	return original, func(ctx context.Context) (mfa.FactorUpdateResult, error) {
		return owner.RecoverFactorUpdate(ctx, query, caller)
	}
}
