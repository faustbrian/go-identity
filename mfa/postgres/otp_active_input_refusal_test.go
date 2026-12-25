package mfapostgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Request-key preparation passes only a proof denial through for the OTP
// step-up send route and redacts every other error to 503. Before this split
// an expired original session surfaced as ForbiddenError, so the caller got
// 503 for its own lapsed session; it now gets the proof denial (403), while a
// clock inversion stays a retryable outage.
func TestOTPStepUpLifetimeRefusal(t *testing.T) {
	original := passwordMFALocaleFactorSession(t, "otp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	spec, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	_, expired := original.Lifetime(spec.IssuedAt.Add(100 * 365 * 24 * time.Hour))
	if expired == nil {
		t.Fatal("fixture session never expires")
	}
	if got := otpStepUpLifetimeRefusal(expired); !errors.As(got, new(identity.ProofDeniedError)) {
		t.Fatal("an expired original session was not a definite proof denial", got)
	}
	_, inverted := original.Lifetime(spec.IssuedAt.Add(-time.Hour))
	if inverted == nil {
		t.Fatal("fixture session accepted a time before issuance")
	}
	if got := otpStepUpLifetimeRefusal(inverted); !errors.As(got, new(identity.UnavailableError)) {
		t.Fatal("a database clock inversion was reported as the caller's refusal", got)
	}
}
