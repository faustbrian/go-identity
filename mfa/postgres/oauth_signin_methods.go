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
// confirmed TOTP factor with its secret and "otp" a confirmed OTP factor whose
// delivery identifier is still verified at its confirmed versions, exactly as
// the challenge commit fence requires; "recovery-code" an active recovery set
// of a confirmed TOTP factor with an unconsumed code, and only beside another
// completable offered method, since the fence never accepts a recovery code
// alone; any other offered method is refused as invalid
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
	// A recovery code alone is not enrollment: the challenge fence needs a
	// completable primary factor among the offered methods beside it.
	if slices.Contains(completable, "recovery-code") && !slices.ContainsFunc(completable, func(m string) bool { return m != "recovery-code" }) {
		return nil, nil
	}
	return completable, nil
}

// oauthCompletableFactorSQL is, per method an OAuth MFA continuation can be
// completed with, whether the user has a factor the challenge commit fence
// would accept: the same eligibility, without its locks.
var oauthCompletableFactorSQL = map[string]string{
	"totp": `SELECT EXISTS(SELECT 1 ` + oauthEligibleTOTPFactor + `)`,
	"otp":  `SELECT EXISTS(SELECT 1 ` + oauthEligibleOTPFactor + `)`,
	// A recovery code completes with an active set of a confirmed TOTP
	// factor that still has an unconsumed code, as recovery completion locks.
	"recovery-code": `SELECT EXISTS(SELECT 1 FROM identity_mfa.recovery_sets r
JOIN identity_mfa.totp_factors t ON t.tenant_id=r.tenant_id AND t.user_id=r.user_id AND t.factor_id=r.factor_id
WHERE r.tenant_id=$1 AND r.user_id=$2 AND r.state=2 AND t.state=2 AND t.confirmed_at IS NOT NULL AND t.encrypted_secret IS NOT NULL
AND EXISTS(SELECT 1 FROM identity_mfa.recovery_codes k WHERE k.tenant_id=r.tenant_id AND k.set_id=r.set_id AND k.consumed_command_id IS NULL))`,
}
