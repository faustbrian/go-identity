package identity

import (
	"testing"

	"github.com/faustbrian/go-audit"
)

func TestCaptchaClosedProviderProjectionStillDeniesNonCaptchaAndReplay(t *testing.T) {
	input := securityInput(t)
	input.Action = SecurityCaptchaReject
	input.Outcome, input.Reason = audit.OutcomeDenied, SecurityProviderDenied
	input.Provider = SecurityProvider{Kind: SecurityProviderTurnstile, Profile: SecurityCaptchaTurnstileFree, Version: 1, Result: SecurityProviderResultDenied}
	if !validCaptchaSecurityInput(input) {
		t.Fatal("valid original CAPTCHA denial rejected")
	}
	foreign := input
	foreign.Provider.Kind = SecurityProviderHIBP
	if validCaptchaSecurityInput(foreign) {
		t.Fatal("HIBP provider admitted as CAPTCHA authority")
	}
	replay := input
	replay.Provider.Result = SecurityProviderReplayed
	if validCaptchaSecurityInput(replay) {
		t.Fatal("CAPTCHA replay fact admitted as canonical rejection")
	}
	mismatch := input
	mismatch.Provider.Result = SecurityProviderBindingMismatch
	if validCaptchaSecurityInput(mismatch) {
		t.Fatal("binding mismatch accepted under generic CAPTCHA action")
	}
	mismatch.Action = SecurityCaptchaBindingMismatch
	if !validCaptchaSecurityInput(mismatch) {
		t.Fatal("exact binding mismatch denial profile changed")
	}
}
