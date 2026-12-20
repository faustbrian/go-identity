package passwordhttp

import (
	"context"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
)

func prepareRequiredPasswordChangeDelivery(ctx context.Context, c SigninConfig, result password.RequiredPasswordChangeResult, a *signinAttempt) error {
	now := c.Now()
	if !c.RequiredPasswordChange || now.IsZero() || !now.Before(result.ExpiresAt) || result.ExpiresAt.After(now.Add(5*time.Minute)) {
		return identityhttp.ErrUnavailable
	}
	if err := result.Proof.Transfer(ctx, func(_ context.Context, wire []byte) error {
		if len(wire) < 32 || len(wire) > 16384 || strings.ContainsAny(string(wire), "\r\n") {
			return identityhttp.ErrUnavailable
		}
		a.requiredChange = string(wire)
		return nil
	}); err != nil {
		return identityhttp.ErrUnavailable
	}
	a.deliveryFresh = func() (fresh bool) {
		defer func() {
			if recover() != nil {
				fresh = false
			}
		}()
		at := c.Now()
		return !at.IsZero() && !at.Before(now) && at.Before(result.ExpiresAt)
	}
	a.out.PasswordChangeRequired, a.out.PasswordChangeID = true, result.ID
	a.out.PasswordChangeExpiresAt = result.ExpiresAt.UTC().Format(time.RFC3339)
	return nil
}
