package postgres

import (
	"context"
	"time"

	"github.com/faustbrian/go-identity/session"
)

// ReadContainer authenticates browser custody against the primary and returns
// only its current routing projection and original absolute expiry. It neither
// authenticates a member nor changes or renews any state; callers must validate
// the original member session independently. No cache or fallback is used.
// Missing, mismatched or expired custody returns ErrSessionSetForbidden with
// zero data. Concurrent calls borrow the executor's existing primary pool.
func (e *AccountSetExecutor) ReadContainer(ctx context.Context, browser AccountSetBrowser) (session.SessionSet, time.Time, error) {
	if e == nil || e.pool == nil || e.pool.Raw() == nil || ctx == nil ||
		browser.Scope.Origin != e.config.Origin || browser.Scope.Audience != e.config.Sessions.Validation.Audience {
		return session.SessionSet{}, time.Time{}, session.ErrInvalidInput
	}
	if browser.Credential == (session.SessionSetCredential{}) {
		return session.SessionSet{}, time.Time{}, session.ErrSessionSetForbidden
	}

	record, err := readAccountSet(ctx, e.pool.Raw(), e.config.Sessions.Repository, browser.Scope, browser.Credential, e.config.ContainerKeys)
	if err != nil {
		return session.SessionSet{}, time.Time{}, err
	}
	return record.set, record.expiresAt, nil
}
