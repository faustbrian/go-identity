package mfapostgres

import (
	"context"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// ReadOAuthSigninCompletableMethods reports which of the offered methods the
// user has a confirmed factor for, in the offered order, so an OAuth signin
// never hands out a continuation nothing can complete. Only "totp" is
// supported today; any other offered method is refused as invalid input
// until its OAuth completion exists. It is preliminary metadata: completion
// re-locks the factor. The borrowed pool and 1ms..5s duration bound the read.
func ReadOAuthSigninCompletableMethods(ctx context.Context, pool *database.Pool, tenant identity.TenantID, user identity.UserID, offered []string, maximumDuration time.Duration) ([]string, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || maximumDuration < time.Millisecond || maximumDuration > 5*time.Second || len(offered) == 0 {
		return nil, invalidAuthority()
	}
	if _, err := identity.ParseIdentifierID(string(tenant)); err != nil {
		return nil, invalidAuthority()
	}
	if _, err := identity.ParseIdentifierID(string(user)); err != nil {
		return nil, invalidAuthority()
	}
	for i, method := range offered {
		if method != "totp" || slices.Contains(offered[:i], method) {
			return nil, invalidAuthority()
		}
	}
	ctx, stop := context.WithTimeout(ctx, maximumDuration)
	defer stop()
	var totp bool
	// The secret clause is defence in depth: the factor CHECK already
	// forbids a confirmed factor without one, but every completion fence
	// requires it, and so does the confirmed-TOTP index.
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=2 AND confirmed_at IS NOT NULL AND encrypted_secret IS NOT NULL)`, string(tenant), string(user)).Scan(&totp); err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return nil, cause
		}
		return nil, identity.UnavailableError{}
	}
	if !totp {
		return nil, nil
	}
	return []string{"totp"}, nil
}
