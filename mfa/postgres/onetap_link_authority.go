package mfapostgres

import (
	"context"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// ReadOneTapLinkFactors observes the signed-in user's known-empty MFA
// generation before the native One Tap link start freezes its original intent.
// Missing, enrolled or corrupt state denies without initialization. Preserve
// this generation and fence it in the start and the link callback. This is
// metadata, not authentication, session admission or a freshness lease. The
// pool is borrowed; maximumDuration is 1ms..5s, bounded by cancellation.
func ReadOneTapLinkFactors(ctx context.Context, pool *database.Pool, tenant identity.TenantID, user identity.UserID, maximumDuration time.Duration) (mfa.FactorAuthority, error) {
	return readKnownEmptyPrimary(ctx, pool, tenant, user, maximumDuration)
}

// RequireOneTapLinkStartFactors locks the original known-empty generation only
// for the exact native signed-in One Tap link start. Like the other explicit
// link profiles, a user with enrolled MFA cannot add a single-factor provider
// login this way. Call in preparation admission, Apply and final checks after
// the session locks, propagating every error to abort. The command must keep
// its exact frozen binding, operation and session-token custody. The lock stays
// with the sole coordinator until commit or abort; nothing is created or renewed.
func RequireOneTapLinkStartFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, expectedVersion uint64) (mfa.FactorAuthority, error) {
	return requireOneTapLinkFactors(ctx, w, owner, command, expectedVersion, false)
}

// RequireOneTapExplicitLinkFactors fences the same original known-empty
// generation for the exact native One Tap link callback, under the same rules
// as RequireOneTapLinkStartFactors. Call it in Apply before the account link and
// in the final check. It does not authenticate the provider assertion.
func RequireOneTapExplicitLinkFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, expectedVersion uint64) (mfa.FactorAuthority, error) {
	return requireOneTapLinkFactors(ctx, w, owner, command, expectedVersion, true)
}

func requireOneTapLinkFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, expectedVersion uint64, callback bool) (mfa.FactorAuthority, error) {
	if ctx == nil || owner == nil || expectedVersion == 0 {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	if err := ctx.Err(); err != nil {
		return mfa.FactorAuthority{}, err
	}
	binding, feature, life, err := w.FeatureScope(owner)
	if err != nil || oneTapLinkFactorScope(command, binding, feature, life, callback) != nil {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	return readKnownEmptyFactors(ctx, w, binding, binding.UserID, expectedVersion)
}

// These mirror identity/postgres OneTapLinkStartOperation and
// OneTapLinkCallbackOperation and their registered owners without changing the
// pinned kernel dependency.
var (
	oneTapLinkStartFactorOperation = identity.FeatureOperation{Owner: "identity/oauth/onetap", OperationID: "identity.oauth.onetap-start",
		SchemaID: "oauth-onetap-start-link-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	oneTapLinkCallbackFactorOperation = identity.FeatureOperation{Owner: "identity/oauth/onetap", OperationID: "identity.oauth.onetap-callback",
		SchemaID: "oauth-onetap-callback-link-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser}
	oneTapLinkStartFactorOwner    = kernel.ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.onetap-initiation", Version: 1}
	oneTapLinkCallbackFactorOwner = kernel.ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.onetap-completion", Version: 1}
)

func oneTapLinkFactorScope(command identity.Command, binding identity.CommandBinding, feature kernel.FeatureRegistration, life kernel.LifecyclePlan, callback bool) error {
	spec, ok := command.Feature()
	_, session := command.SessionToken()
	_, cookie := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	if !ok || !session || cookie || code || recovery || spec.Binding != binding || spec.Operation != feature.Operation || binding.ValidateFor(spec.Operation) != nil ||
		binding.ActorKind != authorization.SubjectUser || binding.UserID == "" || string(binding.ActorID) != string(binding.UserID) || binding.AnonymousFlowID != "" {
		return invalidAuthority()
	}
	if !callback && spec.Operation == oneTapLinkStartFactorOperation && feature.Contributor == oneTapLinkStartFactorOwner &&
		life == (kernel.LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1}) {
		return nil
	}
	if callback && spec.Operation == oneTapLinkCallbackFactorOperation && feature.Contributor == oneTapLinkCallbackFactorOwner &&
		life == (kernel.LifecyclePlan{EventType: "social_provider.account_linked.v1", BeforeVersion: 1, AfterVersion: 2}) {
		return nil
	}
	return invalidAuthority()
}
