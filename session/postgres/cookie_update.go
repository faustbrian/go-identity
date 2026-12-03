package postgres

import (
	"context"
	"slices"

	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

type cookieUpdateProfile struct {
	pool   *database.Pool
	config UpdateExecutorConfig
	keys   []session.CSRFKey
}

var _ session.CookieUpdateExecutor = (*UpdateExecutor)(nil)

// NewCookieUpdateExecutor selects only protected browser label writes. It
// freezes 1..16 eligible named keys for both original admission and the
// prepared successor. It borrows the same primary, policy and coordinator as
// the direct profile and never persists raw proofs. Install the existing
// update and cookie record migrations; no additional schema is needed.
func NewCookieUpdateExecutor(pool *database.Pool, config UpdateExecutorConfig, keys []session.CSRFKey) (*UpdateExecutor, error) {
	if len(keys) == 0 || len(keys) > 16 {
		return nil, session.ErrInvalidCSRF
	}
	for i, key := range keys {
		if key.Version() == 0 {
			return nil, session.ErrInvalidCSRF
		}
		for _, earlier := range keys[:i] {
			if key.Version() == earlier.Version() {
				return nil, session.ErrInvalidCSRF
			}
		}
	}
	config.Execution.Coordinator = copyRevokeCoordinatorConfig(config.Execution.Coordinator)
	e, err := NewUpdateExecutor(pool, config)
	if err != nil {
		return nil, err
	}
	e.cookie = &cookieUpdateProfile{pool: pool, config: config, keys: slices.Clone(keys)}
	return e, nil
}

// CookieUpdateConfigured reports whether this executor is explicitly selected
// for transactional browser synchronizer admission. It performs no IO.
func (e *UpdateExecutor) CookieUpdateConfigured() bool {
	return e != nil && e.cookie != nil && e.owned != nil
}

func (e *UpdateExecutor) executeCookieUpdate(ctx context.Context, request session.UpdateCommandRequest) (session.UpdateExecution, error) {
	if ctx == nil {
		return session.UpdateExecution{}, session.ErrInvalidInput
	}
	command, _ := request.Command()
	u, valid := command.Update()
	proof, protected := request.CookieProof()
	if !valid || !protected || request.Transport() != session.CredentialCookie {
		return session.UpdateExecution{}, session.ErrCSRFDenied
	}
	key, err := selectRevokeCSRFKey(u.Source, proof, e.cookie.keys)
	if err != nil {
		return session.UpdateExecution{}, err
	}
	next, err := u.Successor.CSRFState().Bindings()
	if err != nil || !cookieUpdateKeyMatches(request, next.KeyVersion, e.cookie.keys) {
		return session.UpdateExecution{}, session.ErrCSRFDenied
	}
	// Use an invocation-private participant for the raw original proof, as
	// strict signout does. The shared executor and durable plan never hold it.
	local, err := NewUpdateExecutor(e.cookie.pool, e.cookie.config)
	if err != nil {
		return session.UpdateExecution{}, session.ErrUnavailable
	}
	local.owned.native.cookieUpdate = &revokeCSRFInput{token: proof, key: key}
	return local.executeUpdate(ctx, request)
}

func cookieUpdateKeyMatches(request session.UpdateCommandRequest, version uint32, keys []session.CSRFKey) bool {
	for _, key := range keys {
		if key.Version() == version {
			return request.MatchesCookieUpdateKey(key)
		}
	}
	return false
}
