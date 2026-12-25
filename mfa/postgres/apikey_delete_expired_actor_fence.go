package mfapostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireAPIKeyDeleteExpiredActorTOTPSessionFactor fences the administrator's
// original confirmed TOTP enrollment and factor generation during exact native
// API-key DeleteExpired Work. The native owner must supply the authenticated
// session's retained factor ID and generations, separately fence current actor
// primary and authorization, and check session possession, CSRF and freshness
// in the same Work. A fresh reader result is not replacement session authority.
// Locks remain with the coordinator until commit/abort; propagate every error
// to abort. This guard grants no permission, renews no proof, reads no secret
// and changes neither factor nor API-key state.
func RequireAPIKeyDeleteExpiredActorTOTPSessionFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, actor identity.UserID, factorID string, expected TOTPSessionFactorState) error {
	if ctx == nil || expected.EnrollmentVersion == 0 || expected.AuthorityVersion == 0 {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	if err != nil || !apiKeyDeleteExpiredActorTOTPScopeMatches(binding, registration, lifecycle, actor) {
		return invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	return requireTOTPSessionFactor(ctx, w, binding, actor, factorID, expected)
}

func apiKeyDeleteExpiredActorTOTPScopeMatches(binding identity.CommandBinding, registration kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan, actor identity.UserID) bool {
	if actor == "" || binding.ActorKind != authorization.SubjectUser || binding.UserID != actor || identity.UserID(binding.ActorID) != actor {
		return false
	}
	if registration.Contributor != (kernel.ContributorDescriptor{Owner: "identity/apikey/postgres", ContractID: "identity.apikey", Version: 1}) {
		return false
	}
	operation := identity.FeatureOperation{
		Owner: "identity/apikey", OperationID: "identity.apikey.delete-expired",
		SchemaID: "apikey-delete-expired-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
	}
	if registration.Operation != operation || binding.ValidateFor(operation) != nil {
		return false
	}
	// DeleteExpired creates one native batch aggregate, not a key-owner or
	// API-key record. Its identity and initial lifecycle belong to this command.
	return binding.RecordID == string(binding.CommandID) && lifecycle == (kernel.LifecyclePlan{EventType: "api_key.expired_deleted.v1", AfterVersion: 1})
}
