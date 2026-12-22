package identityhttp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestOAuthAuthorizationPreloginUsesOriginalAnonymousAuthIPBudget(t *testing.T) {
	//glippy:ignore resource-not-closed -- authLimiter registers t.Cleanup for the limiter and its store.
	limiter, backend := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	facts := safeFacts(t, "198.51.100.1")
	for i := 0; i < 21; i++ {
		out, err := limiter.AdmitOAuthAuthorizationPreloginIP(context.Background(), facts)
		if i < 20 && (err != nil || !out.Allowed) || i == 20 && (!errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 30*time.Second) {
			t.Fatal("selected display changed catalog rate.auth ceiling", i, err)
		}
	}
	if out, err := limiter.AdmitOriginalFlow(context.Background(), facts); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed {
		t.Fatal("selected display introduced an independent auth budget", err)
	}
	backend.mode.Store(1)
	if out, err := limiter.AdmitOAuthAuthorizationPreloginIP(context.Background(), safeFacts(t, "198.51.100.2")); !errors.Is(err, identityhttp.ErrRateUnavailable) || out != (identityhttp.AuthRateResult{}) {
		t.Fatal("selected display failed open on original admission outage", err)
	}
}
