//go:build integration

package reference_test

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
)

type referenceNativeOTPReplacementOrigin struct {
	command identity.CommandID
	recover func(context.Context) (mfa.FactorUpdateResult, error)
}

type referenceNativeOTPReplacementOutputWitness func(*testing.T, context.Context, liveStores, reference.StoreConfiguration, identity.CommandResult, referenceNativeOTPReplacementOrigin)

func prepareReferenceOTPReplacementOutputOrigin(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, origin string, messages <-chan string, target organizationTestHuman, predecessor mfa.FactorID) referenceNativeOTPReplacementOrigin {
	t.Helper()
	if len(target.cookies) != 1 || predecessor == "" {
		t.Fatal("original OTP replacement requires the genuine target session and predecessor")
	}
	owner, err := features.MFAOTPFactorReplacement()
	if err != nil {
		t.Fatal("selected native OTP replacement owner unavailable", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-anonymization-otp-replacement"))
	if err != nil {
		t.Fatal("original OTP replacement request key unavailable")
	}
	var result referenceNativeOTPReplacementOrigin
	// The existing fixture obtains one real action-bound proof and observes
	// the active predecessor after verification has advanced its version.
	f.mfaOTPActiveCase = "material-witness"
	proveReferenceMFAOTPActive(t, ctx, f, features, workers, target.cookies[0].Value, target.csrf, origin, predecessor, target.user,
		messages, mfa.OTPAuthenticatedStepUp{}, func(request mfa.FactorUpdateRequest) {
			request.Action, request.Name, request.IdempotencyKey = mfa.Replace, "", key
			out, err := owner.FactorUpdate(ctx, request)
			if out.Replacement != nil {
				defer func() {
					for _, code := range out.Replacement.RecoveryMaterial.Codes {
						code.Destroy()
					}
				}()
			}
			if err != nil || out.CommandID == "" || out.Outcome != identity.CommitOutcomeCommitted ||
				out.Factor.ID == "" || out.Factor.ID == predecessor || out.Factor.State != mfa.FactorPending ||
				out.Replacement == nil || out.Replacement.Enrollment.FactorMethod != "otp" ||
				len(out.Replacement.RecoveryMaterial.Codes) != referenceOTPReplacementRecoveryCodes {
				t.Fatal("genuine OTP replacement did not commit distinct generated output and recovery custody", out.Outcome, err)
			}
			result.command = out.CommandID
			query := identity.RecoveryQuery{
				TenantID: otpTenant, UserID: target.user, ActorID: identity.ActorID(target.user), ActorKind: authorization.SubjectUser,
				OperationID: "identity.mfa.factor-update", CommandID: out.CommandID,
			}
			caller := request.Caller.Clone()
			result.recover = func(ctx context.Context) (mfa.FactorUpdateResult, error) {
				return owner.RecoverFactorUpdate(ctx, query, caller)
			}
		})
	if result.command == "" || result.recover == nil {
		t.Fatal("the genuine OTP proof did not reach replacement")
	}
	return result
}
