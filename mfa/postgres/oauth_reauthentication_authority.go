package mfapostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// RequireOAuthReauthenticationFactors locks the original single-factor OAuth
// session's known-empty MFA generation only for the exact native authenticated
// RP reauthentication start or callback. Call serially during preparation admission,
// Apply and final checks after the native session/account locks. The owner must
// independently authenticate original session possession, provider, directory
// and policy in the same Work. Return every failure to abort the invocation.
//
// The sole coordinator owns Work, its deadlines and factor-row lock until
// commit or rollback. Missing, enrolled or changed authority denies; this never
// adopts a newer generation, initializes factors, mints a proof or session,
// opens a transaction or renews the original session's authority or lease.
func RequireOAuthReauthenticationFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session) error {
	if ctx == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	spec, version, err := oauthSessionFactors(record)
	if err != nil {
		return err
	}
	binding, feature, life, err := w.FeatureScope(owner)
	if err != nil || oauthReauthenticationFactorScope(binding, feature, life, spec) != nil {
		return invalidAuthority()
	}
	_, err = readKnownEmptyFactors(ctx, w, binding, spec.UserID, version)
	return err
}

func oauthReauthenticationFactorScope(binding identity.CommandBinding, feature kernel.FeatureRegistration, life kernel.LifecyclePlan, record session.SessionSpec) error {
	contributor := kernel.ContributorDescriptor{Owner: "identity/oauth/postgres", Version: 1}
	transition := kernel.LifecyclePlan{AfterVersion: 1}
	switch feature.Operation {
	case kernel.OAuthRPReauthenticationStartOperation():
		contributor.ContractID = "identity.oauth.rp-initiation"
		transition.EventType = "oauth.rp_transaction.created.v1"
	case identity.OAuthReauthenticationOperation():
		contributor.ContractID = "identity.oauth.reauthentication"
		transition.EventType = "oauth.reauthenticated.v1"
	default:
		return invalidAuthority()
	}
	if feature.Contributor != contributor || life != transition || binding.ValidateFor(feature.Operation) != nil {
		return invalidAuthority()
	}
	if binding.TenantID != record.TenantID || binding.UserID != record.UserID || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(record.UserID) || binding.AnonymousFlowID != "" {
		return invalidAuthority()
	}
	return nil
}
