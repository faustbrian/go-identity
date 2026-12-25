package passwordpostgres

import (
	"context"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	password "github.com/faustbrian/go-identity/password"
)

// PasswordResetCompletionRateSource authenticates the unchanged committed
// selected source and actual original browser under current disclosure policy.
// Returned subject/challenge/duration are sensitive transport budget input,
// never public discovery or reset permission. Duration is original signed
// issuance, not remaining time. No hidden-proof decryption, code comparison,
// debit, reservation, hashing, provider, mutation or freshness renewal occurs.
// The consuming owner must independently repeat current account/factor checks.
// Calls are bounded, concurrent-safe and return zero metadata on every error.
func (s *EmailOTPResetService) PasswordResetCompletionRateSource(ctx context.Context, tenant identity.TenantID, flow otp.SendFlow, sourceID identity.CommandID, caller authorization.DecisionContext) (user identity.UserID, challenge string, lifetime time.Duration, err error) {
	if ctx == nil || s == nil || s.base == nil || caller.Request.Resource.Type != "identity.user" || caller.Request.Resource.ID != "" {
		return "", "", 0, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, s.base.config().Repository.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if cause := identity.CallerCause(ctx); cause != nil {
			err = cause
		}
		if err != nil {
			user, challenge, lifetime = "", "", 0
		}
	}()
	source, err := s.issuedSource(ctx, tenant, caller, flow, sourceID)
	if err != nil {
		return "", "", 0, err
	}
	selected := source.emailOTP()
	if selected == nil {
		return "", "", 0, identity.ForbiddenError{}
	}
	original := selected.origin
	lifetime = original.Reset.ExpiresAt.Sub(original.Reset.IssuedAt)
	if original.Reset.TenantID != tenant || original.ChallengeID != sourceID || original.Reset.UserID == "" || lifetime < time.Second || lifetime > 10*time.Minute || lifetime%time.Microsecond != 0 {
		return "", "", 0, identity.ForbiddenError{}
	}
	return original.Reset.UserID, string(sourceID), lifetime, nil
}
