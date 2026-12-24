package identityhttp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// Assertion options share rate.auth's original IP budget, like passkey
// options, and select only their own operation.
func TestSecurityKeyAssertOptionsRateSharesOriginalIPBudget(t *testing.T) {
	now := func() time.Time { return time.Unix(1800000000, 0) }
	l, _ := authLimiter(t, now)
	facts := safeFacts(t, "198.51.100.1")
	for i := range 20 {
		if out, err := l.AdmitSecurityKeyAssertOptionsIP(context.Background(), facts); err != nil || !out.Allowed {
			t.Fatal("assertion options IP denied early", i, err)
		}
	}
	if out, err := l.AdmitOriginalFlow(context.Background(), facts); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed {
		t.Fatal("assertion options escaped original auth IP budget", out, err)
	}
	if _, err := l.Admit(context.Background(), facts, identityhttp.AuthRateRequest{OperationID: "identity.mfa.security-key-assert-options", Identifier: "person@example.invalid"}); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("assertion options changed the generic signin rate policy")
	}
}
