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
// never hands out a continuation nothing can complete. "totp" needs a
// confirmed TOTP factor with its secret and "otp" a confirmed OTP factor with
// its delivery identifier; any other offered method is refused as invalid
// input until its OAuth completion exists. Each factor table is read only when
// its method is offered, so a graph without OTP storage never touches it. It
// is preliminary metadata: completion re-locks the factor. The borrowed pool
// and 1ms..5s duration bound the read.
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
		if _, known := oauthCompletableFactorSQL[method]; !known || slices.Contains(offered[:i], method) {
			return nil, invalidAuthority()
		}
	}
	ctx, stop := context.WithTimeout(ctx, maximumDuration)
	defer stop()
	var completable []string
	for _, method := range offered {
		var confirmed bool
		if err := pool.Raw().QueryRow(ctx, oauthCompletableFactorSQL[method], string(tenant), string(user)).Scan(&confirmed); err != nil {
			if cause := identity.CallerCause(ctx); cause != nil {
				return nil, cause
			}
			return nil, identity.UnavailableError{}
		}
		if confirmed {
			completable = append(completable, method)
		}
	}
	return completable, nil
}

// oauthCompletableFactorSQL is, per method an OAuth MFA continuation can be
// completed with, whether the user has a confirmed factor. The TOTP secret
// clause is defence in depth: the factor CHECK already forbids a confirmed
// factor without one, but every completion fence requires it. A confirmed OTP
// factor always retains its delivery identifier (its state CHECK).
var oauthCompletableFactorSQL = map[string]string{
	"totp": `SELECT EXISTS(SELECT 1 FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=2 AND confirmed_at IS NOT NULL AND encrypted_secret IS NOT NULL)`,
	"otp":  `SELECT EXISTS(SELECT 1 FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=2 AND confirmed_at IS NOT NULL AND identifier_id IS NOT NULL)`,
}
