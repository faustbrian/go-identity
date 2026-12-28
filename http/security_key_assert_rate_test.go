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

// The authenticated step-up options arm has its own tenant/IP and
// tenant/subject buckets: it never spends the login arm's pre-auth budget,
// and one subject's exhaustion leaves another subject admitted.
func TestSecurityKeyStepUpOptionsRateIsItsOwnDimension(t *testing.T) {
	now := func() time.Time { return time.Unix(1800000000, 0) }
	l, _ := authLimiter(t, now)
	facts := safeFacts(t, "198.51.100.2")
	for i := range 20 {
		if out, err := l.AdmitSecurityKeyStepUpOptions(context.Background(), facts, "user-a"); err != nil || !out.Allowed {
			t.Fatal("step-up options denied early", i, err)
		}
	}
	if out, err := l.AdmitSecurityKeyStepUpOptions(context.Background(), facts, "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter <= 0 {
		t.Fatal("step-up options escaped their own budget", out, err)
	}
	if out, err := l.AdmitSecurityKeyAssertOptionsIP(context.Background(), facts); err != nil || !out.Allowed {
		t.Fatal("step-up options spent the login arm's pre-auth budget", err)
	}
	// Each bucket limits on its own: the exhausted address refuses a new
	// subject, and the exhausted subject is refused from a new address.
	if _, err := l.AdmitSecurityKeyStepUpOptions(context.Background(), facts, "user-c"); !errors.Is(err, identityhttp.ErrRateLimited) {
		t.Fatal("the address bucket did not limit a new subject", err)
	}
	if _, err := l.AdmitSecurityKeyStepUpOptions(context.Background(), safeFacts(t, "198.51.100.4"), "user-a"); !errors.Is(err, identityhttp.ErrRateLimited) {
		t.Fatal("the subject bucket did not limit a new address", err)
	}
	other := safeFacts(t, "198.51.100.3")
	for i := range 20 {
		if out, err := l.AdmitSecurityKeyStepUpOptions(context.Background(), other, "user-b"); err != nil || !out.Allowed {
			t.Fatal("another subject and address shared the exhausted buckets", i, err)
		}
	}
	for _, user := range []string{"", "user a", "user\n"} {
		if _, err := l.AdmitSecurityKeyStepUpOptions(context.Background(), facts, user); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("an invalid subject was admitted", user)
		}
	}
}
