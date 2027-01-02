package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func privacyDownloadIssueWindow(now time.Time, lifetime session.Lifetime, created, artifactEnd time.Time, maximum time.Duration) (time.Time, time.Time, error) {
	if now.IsZero() || created.IsZero() || !lifetime.Fresh || maximum < time.Second || maximum > 5*time.Minute {
		return time.Time{}, time.Time{}, identity.ForbiddenError{}
	}
	issued := now.UTC().Truncate(time.Second)
	expires := issued.Add(maximum)
	if artifactEnd.Before(expires) {
		expires = artifactEnd
	}
	if lifetime.ExpiresAt.Before(expires) {
		expires = lifetime.ExpiresAt
	}
	expires = expires.UTC().Truncate(time.Second)
	if issued.Unix() <= 0 || issued.Before(created) || !now.Before(expires) || expires.UTC().Year() > 9999 {
		return time.Time{}, time.Time{}, identity.ForbiddenError{}
	}
	return issued, expires, nil
}
