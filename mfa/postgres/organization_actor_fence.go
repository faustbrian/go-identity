package mfapostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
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
	if err := identity.CallerCause(ctx); err != nil {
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

// RequireOrganizationActorPasskeySessionFactors fences the acting user's
// original known-empty factor generation retained by its passkey session
// during native organization membership or invitation Work. It admits the
// same consumers as RequireOrganizationActorTOTPSessionFactor: go-organization's
// two native contributors, operations owned by "organization", and a command
// whose actor is the session's user acting in its tenant. A passkey/TOTP,
// continued or organization-selected record denies. The native owner must fence
// the actor's directory and passkey credential first and the RP mapping after
// this factor lock. Propagate every error to abort; nothing is mutated.
func RequireOrganizationActorPasskeySessionFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session) error {
	if ctx == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	spec, version, err := passkeySessionFactorRecord(record)
	if err != nil {
		return err
	}
	binding, registration, _, err := w.FeatureScope(owner)
	if err != nil || binding.TenantID != spec.TenantID || !organizationActorTOTPScopeMatches(binding, registration, spec.UserID) {
		return invalidAuthority()
	}
	_, err = readKnownEmptyFactors(ctx, w, binding, spec.UserID, version)
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	return err
}

// OrganizationActorFactorScope reports whether binding and registration are
// native organization membership or invitation Work whose actor is user, the
// scope both organization actor factor fences admit. Other owners use it to
// keep their organization actor fences on exactly the same consumers.
func OrganizationActorFactorScope(binding identity.CommandBinding, registration kernel.FeatureRegistration, user identity.UserID) bool {
	return organizationActorTOTPScopeMatches(binding, registration, user)
}
