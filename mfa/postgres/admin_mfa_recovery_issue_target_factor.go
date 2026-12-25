package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireAdminMFARecoveryIssueTargetFactor locks the target's exact post-reset
// factor generation in the original registered issuance Work. It accepts only
// the unchanged positive lifecycle generation bound to the complete typed
// intent; approval capture and reset commands cannot use this fence.
//
// The composer must first acquire its ordered target/actor directory and policy
// fences and separately prove the original reset committed. This is a current
// generation fence, not reset-commit, approval or recovery-policy evidence.
// A one-factor reset may leave other factors, so it does not require empty
// inventory. Missing authority denies rather than initializing known-empty state.
// Native factor writers take this same authority lock before changing factors;
// keep Work open through issuance staging and commit and propagate every error.
// This function changes no factors or sessions and starts no transaction.
func RequireAdminMFARecoveryIssueTargetFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, intent mfa.AdminMFARecoveryIssueIntent) (mfa.FactorAuthority, error) {
	if ctx == nil || intent.Validate() != nil {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return mfa.FactorAuthority{}, err
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return mfa.FactorAuthority{}, err
	}
	binding, registration, life, err := w.FeatureScope(owner)
	if err != nil || !adminMFARecoveryIssueTargetFactorScopeMatches(command, binding, registration, life, intent) {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	state, err := readFactorAuthority(ctx, w, binding, intent.Spec().UserID, intent.Spec().ResetFactorAuthorityVersion)
	if err != nil {
		return mfa.FactorAuthority{}, err
	}
	if err := identity.CallerCause(ctx); err != nil {
		return mfa.FactorAuthority{}, err
	}
	return state, nil
}

func adminMFARecoveryIssueTargetFactorScopeMatches(command identity.Command, binding identity.CommandBinding, registration kernel.FeatureRegistration, life kernel.LifecyclePlan, intent mfa.AdminMFARecoveryIssueIntent) bool {
	if registration.Operation != adminMFARecoveryIssueActorOperation() || !adminMFARecoveryIssueActorTOTPScopeMatches(command, binding, registration, intent, identity.UserID(binding.ActorID)) {
		return false
	}
	// The issuing command observes the reset authority; it must not declare a
	// fresh factor mutation or substitute a new generation during retry.
	expected := intent.Spec().ResetFactorAuthorityVersion
	return life.BeforeVersion == expected && life.AfterVersion == expected
}
