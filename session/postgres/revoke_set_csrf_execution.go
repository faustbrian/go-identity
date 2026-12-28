package postgres

import (
	"context"
	"fmt"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// CookieRevokeSetExecutor selects stored-CSRF enforcement for fresh cookie
// self-service revoke-other/all. It borrows the pool and trusted dependencies,
// copies configuration and eligible keys, and starts no goroutines. Each call
// creates an invocation-private native participant; token/key custody is never
// shared or persisted. Existing native set mutation and recovery remain owners.
// Immutable instances are concurrency-safe. Zero is invalid.
type CookieRevokeSetExecutor struct {
	pool   *database.Pool
	config RevokeSetExecutorConfig
	keys   []session.CSRFKey
	base   *RevokeSetExecutor
	peers  enterpriseCookiePeers
}

var _ session.RevokeSetExecutor = (*CookieRevokeSetExecutor)(nil)
var _ session.CSRFRevokeSetExecutor = (*CookieRevokeSetExecutor)(nil)

// NewCookieRevokeSetExecutor validates the same composition and migrations as
// NewRevokeSetExecutor, with 1..4 dedicated eligible keys of distinct positive
// versions. It performs no IO. Named-key eligibility/retirement is explicit
// trusted deployment policy; alternate material is never tried. Dependencies
// must remain bounded/concurrency-safe and outlive all calls. Caller-owned
// coordinator maps/policies and the key slice are copied during construction.
func NewCookieRevokeSetExecutor(pool *database.Pool, c RevokeSetExecutorConfig, keys []session.CSRFKey) (*CookieRevokeSetExecutor, error) {
	return newCookieRevokeSetExecutor(pool, c, keys, enterpriseCookiePeers{})
}

// NewCookieRevokeSetExecutorWithSSOSAML also admits callers signed in with
// the exact SAML profile, and with the optional OAuth2 profile, to revoke
// their other or all sessions. Use the same selections as c.Sessions and
// revoke-one. The optional OAuth2 config is copied.
func NewCookieRevokeSetExecutorWithSSOSAML(pool *database.Pool, c RevokeSetExecutorConfig, keys []session.CSRFKey, selection SSOSAMLSessionAdmission, oauth2 *SSOOAuth2SessionAdmission) (*CookieRevokeSetExecutor, error) {
	peers := enterpriseCookiePeers{saml: &selection}
	if oauth2 != nil {
		peer := *oauth2
		peers.oauth2 = &peer
	}
	return newCookieRevokeSetExecutor(pool, c, keys, peers)
}

// NewCookieRevokeSetExecutorWithSSOOAuth2 also admits callers signed in with
// the exact OAuth2 profile to revoke their other or all sessions.
func NewCookieRevokeSetExecutorWithSSOOAuth2(pool *database.Pool, c RevokeSetExecutorConfig, keys []session.CSRFKey, selection SSOOAuth2SessionAdmission) (*CookieRevokeSetExecutor, error) {
	return newCookieRevokeSetExecutor(pool, c, keys, enterpriseCookiePeers{oauth2: &selection})
}

func newCookieRevokeSetExecutor(pool *database.Pool, c RevokeSetExecutorConfig, keys []session.CSRFKey, peers enterpriseCookiePeers) (*CookieRevokeSetExecutor, error) {
	if len(keys) < 1 || len(keys) > 4 {
		return nil, session.ErrInvalidCSRF
	}
	for i, key := range keys {
		if key.Version() == 0 {
			return nil, session.ErrInvalidCSRF
		}
		for _, previous := range keys[:i] {
			if previous.Version() == key.Version() {
				return nil, session.ErrInvalidCSRF
			}
		}
	}
	c.Execution.Coordinator = copyRevokeCoordinatorConfig(c.Execution.Coordinator)
	if c.SSOOIDC != nil {
		selected := *c.SSOOIDC
		c.SSOOIDC = &selected
	}
	base, err := newRevokeSetExecutor(pool, c, peers)
	if err != nil {
		return nil, err
	}
	return &CookieRevokeSetExecutor{pool: pool, config: c, peers: peers, keys: append([]session.CSRFKey(nil), keys...), base: base}, nil
}

// ExecuteRevokeSet rejects direct/legacy dispatch without IO or reservation.
// Cookie callers must use the explicit strict method with opaque token custody.
func (*CookieRevokeSetExecutor) ExecuteRevokeSet(context.Context, session.RevokeSetRequest) (session.RevokeSetExecutionResult, error) {
	return session.RevokeSetExecutionResult{}, session.ErrCSRFDenied
}

// ExecuteRevokeSetWithCSRF checks original reader/freshness custody and its exact
// state-named key before reservation, then checks the exact active primary
// source/family and token after the existing ordered set write fences on the
// same Work, before any mutation. Errors abort that transaction. Existing
// authorization, atomic whole-set bounds, audit/outbox, deadlines, panic and
// ambiguous-result semantics are unchanged. Replay is historical metadata, not
// current admission or permission to issue a replacement command.
func (e *CookieRevokeSetExecutor) ExecuteRevokeSetWithCSRF(ctx context.Context, request session.RevokeSetRequest) (session.RevokeSetExecutionResult, error) {
	if ctx == nil || e == nil || e.base == nil || len(e.keys) == 0 {
		return session.RevokeSetExecutionResult{}, session.ErrInvalidInput
	}
	invocation, err := newRevokeSetExecutor(e.pool, e.config, e.peers)
	if err != nil {
		return session.RevokeSetExecutionResult{}, session.ErrUnavailable
	}
	return invocation.executeRevokeSet(ctx, request, e.keys)
}

func cookieRevokeSetSuccessor(source session.Session, csrf *revokeCSRFInput) (session.Session, error) {
	if csrf == nil {
		return session.Session{}, session.ErrCSRFDenied
	}
	successor, err := revokeSetSuccessor(source)
	if err != nil {
		return session.Session{}, err
	}
	spec, err := successor.Bindings()
	if err != nil {
		return session.Session{}, err
	}
	// CSRF.Digest frames the exact session version (session/csrf.go).
	// Rebinding the old HMAC would strand the surviving cookie after revoke-other.
	state, err := csrf.token.Digest(csrf.key, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		return session.Session{}, err
	}
	if continuation, ok := source.CredentialContinuation(); ok {
		return session.NewContinuedPasswordSession(spec, state, continuation)
	}
	if factor := source.MFAAuthentication(); factor != (session.MFAAuthentication{}) {
		return passwordMFASetSuccessor(spec, factor, state)
	}
	return session.NewSessionWithCSRF(spec, state)
}

// RecoverRevokeSetCommand reads scoped historical evidence under current trusted
// policy, without token custody, reservation or execution permission. Native
// descriptors are unchanged, so the existing owner also recovers after restart.
func (e *CookieRevokeSetExecutor) RecoverRevokeSetCommand(ctx context.Context, query identity.RecoveryQuery, caller authorization.DecisionContext) (RevokeSetRecoveryResult, error) {
	if e == nil || e.base == nil {
		return RevokeSetRecoveryResult{}, session.ErrInvalidInput
	}
	return e.base.RecoverRevokeSetCommand(ctx, query, caller)
}

// Format prevents traversal of borrowed runtime dependencies and secret keys.
func (CookieRevokeSetExecutor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.CookieRevokeSetExecutor(redacted)"))
}

// MarshalJSON denies implicit runtime/secret export.
func (CookieRevokeSetExecutor) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit runtime/secret text export.
func (CookieRevokeSetExecutor) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
