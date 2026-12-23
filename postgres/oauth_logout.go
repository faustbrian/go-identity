package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

const oauthLogoutStartPurpose = "identity.oauth.logout-start"
const oauthLogoutCompletePurpose = "identity.oauth.logout-complete"

// OAuthLogoutStartOperation selects the authenticated RP-Initiated Logout start
// for a social OIDC provider. The command targets the original local session, not the provider or
// a session family. This declaration grants no session or provider authority.
func OAuthLogoutStartOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/oauth", OperationID: oauthLogoutStartPurpose,
		SchemaID: "oauth-rp-logout-start-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// OAuthLogoutStartDescriptor identifies the native OAuth logout start contributor.
// Scope checks also require the coordinator's exact active instance.
func OAuthLogoutStartDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "oauth/postgres", ContractID: "oauth.logout-start", Version: 1}
}

// OAuthLogoutCompleteOperation selects RP-Initiated Logout completion.
// Its trusted service actor targets the original user and logout transaction
// selected by sealed callback state, never an inbound issuer or session cookie.
// The OAuth owner must validate and consume that state; this declaration grants
// no session, credential or provider authority.
func OAuthLogoutCompleteOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/oauth", OperationID: oauthLogoutCompletePurpose,
		SchemaID: "oauth-rp-logout-complete-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// OAuthLogoutCompleteDescriptor identifies the native OAuth logout completion owner,
// separately from logout start. It grants no execution or state-consumption
// authority; the coordinator selects the exact registered participant.
func OAuthLogoutCompleteDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "oauth/postgres", ContractID: "oauth.logout-complete", Version: 1}
}

// RequireOAuthLogoutStartScope admits the exact native OAuth logout start invocation and
// original self-user session transition. It does not read the session, extend
// evidence, or authorize any effect by itself. Denials poison live Work so
// ignoring this result cannot commit earlier effects.
func (w Work) RequireOAuthLogoutStartScope(ctx context.Context, owner FeatureExecutionContributor, tenant identity.TenantID, user identity.UserID, sessionID string, version uint64) error {
	return w.requireSSOSelfLogoutScope(ctx, owner, tenant, user, sessionID, version, OAuthLogoutStartOperation(), OAuthLogoutStartDescriptor())
}
