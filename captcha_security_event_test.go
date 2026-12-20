package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-audit"
)

func TestCaptchaRejectionCanonicalEventProfile(t *testing.T) {
	input := securityInput(t)
	builder, err := NewIdentitySecurityEventV1(testWall(input.OccurredAt))
	if err != nil {
		t.Fatal(err)
	}
	input.Action = SecurityCaptchaReject
	input.Outcome, input.Reason = audit.OutcomeDenied, SecurityProviderDenied
	input.Provider = SecurityProvider{Kind: SecurityProviderTurnstile, Profile: SecurityCaptchaTurnstileFree, Version: 1, Result: SecurityProviderResultDenied}
	for _, mismatch := range []bool{false, true} {
		if mismatch {
			input.Action, input.Provider.Result = SecurityCaptchaBindingMismatch, SecurityProviderBindingMismatch
		}
		record, err := builder.Build(context.Background(), input)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := audit.CanonicalJSON(record)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := audit.ParseCanonicalJSON(encoded, audit.DefaultLimits())
		if err != nil || decoded.Action() != string(input.Action) || decoded.ReasonCode() != "provider_denied" || decoded.Attributes()["provider.result"] != string(input.Provider.Result) || decoded.Attributes()["identity.profile"] != "identity.security.v1" || !record.RedactionApplied() {
			t.Fatal("CAPTCHA rejection lost its canonical safe profile", err)
		}
	}
	input.Provider.Profile = "captcha.unregistered"
	if _, err := builder.Build(context.Background(), input); !errors.Is(err, ErrInvalidSecurityEvent) {
		t.Fatal("unregistered CAPTCHA profile accepted", err)
	}
	input.Provider.Profile = SecurityCaptchaTurnstileFree
	for _, change := range []func(*SecurityEventInput){
		func(i *SecurityEventInput) { i.Outcome, i.Reason = audit.OutcomeSucceeded, SecurityCompleted },
		func(i *SecurityEventInput) { i.Provider.Version = 0 },
		func(i *SecurityEventInput) { i.Provider.Kind = SecurityProviderHCaptcha },
		func(i *SecurityEventInput) { i.Action = SecurityCaptchaReject },
		func(i *SecurityEventInput) { i.SubjectID = "synthetic-untrusted-identifier" },
	} {
		invalid := input
		change(&invalid)
		if _, err := builder.Build(context.Background(), invalid); !errors.Is(err, ErrInvalidSecurityEvent) {
			t.Fatal("contradictory rejection profile was accepted", err)
		}
	}
}
