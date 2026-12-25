package mfapostgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func adminMFAResetOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-reset",
		SchemaID: "mfa-admin-reset", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func adminMFAResetApprovalOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.admin-reset-approval",
		SchemaID: "mfa-admin-reset-approval", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// RequireAdminMFAResetActorTOTP fences the original factor in the selected
// password-and-TOTP administrative recovery profile. Capture fences the
// approver's own session factor; reset fences the initiating administrator's
// independently authenticated one before factor or session effects. Callers
// supply only versions derived from that original session and must already
// hold the ordered user and authorization fences. This does not admit a
// session, decide recovery policy, authenticate an approval, or renew proof.
func RequireAdminMFAResetActorTOTP(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, actor identity.UserID, factorID string, expected TOTPSessionFactorState) error {
	if ctx == nil || expected.EnrollmentVersion == 0 || expected.AuthorityVersion == 0 {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	binding, registration, life, err := w.FeatureScope(owner)
	if err != nil || !adminMFAResetActorTOTPScopeMatches(command, binding, registration, life, actor) {
		return invalidAuthority()
	}
	switch registration.Operation {
	case adminMFAResetApprovalOperation():
		err = w.RequireFeatureExecutionCommand(ctx, owner, command)
	case adminMFAResetOperation():
		// If initiator and target are the same, this Work may deliberately
		// revoke the actor's original factor. Never treat a post-effect read
		// of that row as the pre-mutation admission.
		err = w.RequireFeatureCommand(ctx, owner, command)
	}
	if err != nil {
		return err
	}
	return requireTOTPSessionFactor(ctx, w, binding, actor, factorID, expected)
}

func adminMFAResetActorTOTPScopeMatches(command identity.Command, binding identity.CommandBinding, feature kernel.FeatureRegistration, life kernel.LifecyclePlan, actor identity.UserID) bool {
	if feature.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) ||
		binding.ValidateFor(feature.Operation) != nil || binding.ActorKind != authorization.SubjectUser ||
		identity.UserID(binding.ActorID) != actor {
		return false
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != binding || spec.Operation != feature.Operation {
		return false
	}
	switch feature.Operation {
	case adminMFAResetApprovalOperation():
		return actor != binding.UserID && binding.RecordID == string(binding.CommandID) &&
			life == (kernel.LifecyclePlan{EventType: "factor.reset_approval_recorded.v1", AfterVersion: 1})
	case adminMFAResetOperation():
		return binding.RecordID == string(binding.UserID) && life.BeforeVersion > 0 && life.BeforeVersion < math.MaxUint64 &&
			life == (kernel.LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: life.BeforeVersion, AfterVersion: life.BeforeVersion + 1})
	default:
		return false
	}
}
