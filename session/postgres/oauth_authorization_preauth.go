package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// NewOAuthAuthorizationPreAuthIssueExecutor selects original pre-auth issuance
// for exactly one trusted OAuth authorization scope. The OAuth owner supplies
// already-validated current client/version, redirect and complete request
// commitment; this constructor performs no client lookup or authorization.
// It retains the existing anonymous-flow coordinator, audit, outbox, original
// commitment and outcome-only recovery. No cookie, context signature, session
// or authorization grant is delivered by this native executor. The root's
// ordinary PreAuthIssuer remains unavailable for this profile.
//
// Install the existing PreAuthMigrationSource and PreAuthIssueMigrationSource
// and upgrade every relevant reader before selecting schema-4 records. No new
// table or migration is required. The dependencies are borrowed and construction
// does no I/O. Use a distinct explicit root issuer for commit-gated delivery.
func NewOAuthAuthorizationPreAuthIssueExecutor(pool *database.Pool, c PreAuthIssueExecutorConfig, scope session.OAuthAuthorizationPreAuthScope) (*PreAuthIssueExecutor, error) {
	if scope.Validate() != nil || c.Purpose != session.PreAuthOAuthAuthorization ||
		c.Action != session.OAuthAuthorizationPreAuthAction || c.Origin != scope.Issuer || c.CallbackURL != scope.RedirectURI {
		return nil, session.ErrInvalidInput
	}
	return newPreAuthIssueExecutorOwner(pool, c, session.PreAuthProviderBinding{}, false, scope)
}

// ReadOAuthAuthorizationPreAuth loads only the exact selected private OAuth
// transaction from the borrowed primary. It verifies physical index/record
// agreement and complete scope, not expiry, cookie possession or consumption.
// The original OAuth owner must verify the cookie and current client/request;
// an identifier, loaded record or signed context alone grants no authority.
func ReadOAuthAuthorizationPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, tenant identity.TenantID, id identity.PreAuthTransactionID, scope session.OAuthAuthorizationPreAuthScope) (session.PreAuthTransaction, error) {
	if scope.Validate() != nil {
		return session.PreAuthTransaction{}, identity.InvalidInputError{Field: "session_oauth_authorization_preauth"}
	}
	return readPreAuthOwner(ctx, q, c, tenant, id, preAuthIssueProfile{oauthAuthorization: scope})
}

// RequireOAuthAuthorizationPreAuth locks the exact original issued primary flow
// in the caller's sole coordinator transaction and checks its immutable scope,
// cookie commitment, version and database time after the lock. It authenticates
// neither a browser nor a client and does not reserve, consume or renew a flow.
// The original OAuth owner must first derive the expected cookie commitment
// from actual custody and check current client/version and full request policy.
// Autocommit pools and independently begun production transactions are forbidden;
// every error must abort/poison the same owning protected transaction.
func RequireOAuthAuthorizationPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, record session.PreAuthTransaction, scope session.OAuthAuthorizationPreAuthScope) error {
	if scope.Validate() != nil {
		return identity.InvalidInputError{Field: "session_oauth_authorization_preauth"}
	}
	return requirePreAuthOwner(ctx, q, c, record, preAuthIssueProfile{oauthAuthorization: scope})
}
