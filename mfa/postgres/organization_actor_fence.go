package mfapostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireOrganizationActorTOTPSessionFactor fences the acting user's original
// confirmed TOTP enrollment and factor generation during native organization
// membership or invitation Work. Only go-organization's two native
// contributors and operations owned by "organization" qualify, and the
// command's actor must be that user; the command's target may be another
// user. The native owner must supply the authenticated session's retained
// factor ID and generations, fence the actor's directory and password
// first, and fence authorization and check session possession and freshness
// in the same Work. Locks remain with the coordinator until commit or abort;
// propagate every error to abort. This guard grants no permission, renews no
// proof, reads no secret and changes no factor or organization state.
func RequireOrganizationActorTOTPSessionFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, actor identity.UserID, factorID string, expected TOTPSessionFactorState) error {
	if ctx == nil || expected.EnrollmentVersion == 0 || expected.AuthorityVersion == 0 {
		return invalidAuthority()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	binding, registration, _, err := w.FeatureScope(owner)
	if err != nil || !organizationActorTOTPScopeMatches(binding, registration, actor) {
		return invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	return requireTOTPSessionFactor(ctx, w, binding, actor, factorID, expected)
}

func organizationActorTOTPScopeMatches(binding identity.CommandBinding, registration kernel.FeatureRegistration, actor identity.UserID) bool {
	if actor == "" || binding.ActorKind != authorization.SubjectUser || identity.UserID(binding.ActorID) != actor {
		return false
	}
	switch registration.Contributor {
	case kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1},
		kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.invitation", Version: 1}:
	default:
		return false
	}
	return registration.Operation.Owner == "organization" && binding.ValidateFor(registration.Operation) == nil
}
