package postgres

import (
	"context"

	authorization "github.com/faustbrian/go-authorization/v3"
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

// ReserveOAuthAuthorizationPreAuth reserves only the exact selected original
// OAuth flow for the current public-password authorize command. The OAuth owner
// must first verify actual cookie custody, current client/version and complete
// request policy. Derive use from the live sealed Work, never request input.
// This borrows that Work's sole transaction; no independent connection or
// autocommit pool is permitted. Every error must abort/poison the transaction.
func ReserveOAuthAuthorizationPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, scope session.OAuthAuthorizationPreAuthScope, use PreAuthUse) error {
	return transitionOAuthAuthorizationPreAuth(ctx, q, c, record, scope, use, false)
}

// FinalizeOAuthAuthorizationPreAuth consumes only the exact selected reserved
// flow and command/fingerprint/generation owner, inside the same transaction as
// the protected OAuth effects. It retains locked-primary expiry and original
// custody checks, never renews or releases a flow, and denies terminal replay.
// Every error must abort/poison that transaction. Ambiguous outcomes and retries
// remain with the original coordinator command, not another consumption call.
func FinalizeOAuthAuthorizationPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, scope session.OAuthAuthorizationPreAuthScope, use PreAuthUse) error {
	return transitionOAuthAuthorizationPreAuth(ctx, q, c, record, scope, use, true)
}

func transitionOAuthAuthorizationPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, scope session.OAuthAuthorizationPreAuthScope, use PreAuthUse, final bool) error {
	if scope.Validate() != nil {
		return identity.InvalidInputError{Field: "session_oauth_authorization_preauth"}
	}
	return transitionSelectedPreAuth(ctx, q, c, record, use, preAuthTransitionSelection{final: final, oauthAuthorization: scope})
}

func validOAuthAuthorizationPreAuthUse(use PreAuthUse, record session.PreAuthTransactionSpec) bool {
	op := identity.FeatureOperation{Owner: "oauth-server", OperationID: "identity.oauth-server.authorize", SchemaID: "identity.oauth-server.authorize.public-password-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser}
	b, intent := use.Command, record.Binding.Intent
	samePolicy := b.PolicyID == intent.PolicyID && b.PolicyVersion == intent.PolicyVersion
	// The authorize owner uses its command ID as the new grant's record ID;
	// the browser flow remains independently bound by the exact original record.
	sameGrant := b.RecordID == string(b.CommandID)
	return intent.Purpose == session.PreAuthOAuthAuthorization && intent.Action == session.OAuthAuthorizationPreAuthAction &&
		b.TenantID == intent.TenantID && samePolicy && sameGrant && b.ActorKind == authorization.SubjectUser && string(b.ActorID) == string(b.UserID) &&
		use.Fingerprint != ([32]byte{}) && use.Generation != 0 && b.ValidateFor(op) == nil
}
