package identity

import (
	"context"
	"errors"
	"maps"
	"testing"

	"github.com/faustbrian/go-audit"
)

func TestCaptchaReplayCanonicalEventProfile(t *testing.T) {
	input := securityInput(t)
	builder, err := NewIdentitySecurityEventV1(testWall(input.OccurredAt))
	if err != nil {
		t.Fatal(err)
	}
	input.Action = SecurityCaptchaReplay
	input.Outcome, input.Reason = audit.OutcomeDenied, SecurityReplayed
	for _, provider := range []SecurityProvider{
		{Kind: SecurityProviderTurnstile, Profile: SecurityCaptchaTurnstileFree, Version: 1, Result: SecurityProviderReplayed},
		{Kind: SecurityProviderRecaptcha, Profile: SecurityCaptchaRecaptchaStandard, Version: 1, Result: SecurityProviderReplayed},
		{Kind: SecurityProviderHCaptcha, Profile: SecurityCaptchaHCaptchaPublisherPro, Version: 1, Result: SecurityProviderReplayed},
		{Kind: SecurityProviderCaptchaFox, Profile: SecurityCaptchaCaptchaFoxFree, Version: 1, Result: SecurityProviderReplayed},
	} {
		t.Run(string(provider.Kind), func(t *testing.T) {
			candidate := input
			candidate.Provider = provider
			record, err := builder.Build(context.Background(), candidate)
			if err != nil {
				t.Fatal("registered CAPTCHA replay profile was rejected", err)
			}
			encoded, err := audit.CanonicalJSON(record)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := audit.ParseCanonicalJSON(encoded, audit.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]string{
				"identity.profile": "identity.security.v1",
				"command.id":       string(input.CommandID),
				"retention.class":  "protected",
				"provider.kind":    string(provider.Kind),
				"provider.profile": string(provider.Profile),
				"provider.version": "1",
				"provider.result":  "replayed",
			}
			if decoded.Action() != "identity.captcha.detect_replay" || decoded.Outcome() != audit.OutcomeDenied || decoded.ReasonCode() != "replayed" {
				t.Fatal("CAPTCHA replay event lost its canonical denial classification")
			}
			if decoded.Description() != "" || !record.RedactionApplied() || !decoded.Changes().NoChange() || !maps.Equal(decoded.Attributes(), want) {
				t.Fatal("CAPTCHA replay event lost its closed redacted metadata profile")
			}
		})
	}
}

func TestCaptchaReplayCanonicalEventRejectsContradictoryMetadata(t *testing.T) {
	input := securityInput(t)
	builder, err := NewIdentitySecurityEventV1(testWall(input.OccurredAt))
	if err != nil {
		t.Fatal(err)
	}
	input.Action = SecurityCaptchaReplay
	input.Outcome, input.Reason = audit.OutcomeDenied, SecurityReplayed
	input.Provider = SecurityProvider{Kind: SecurityProviderTurnstile, Profile: SecurityCaptchaTurnstileFree, Version: 1, Result: SecurityProviderReplayed}
	for name, change := range map[string]func(*SecurityEventInput){
		"success":                       func(i *SecurityEventInput) { i.Outcome, i.Reason = audit.OutcomeSucceeded, SecurityCompleted },
		"unknown":                       func(i *SecurityEventInput) { i.Outcome, i.Reason = audit.OutcomeUnknown, SecurityCommitUnknown },
		"unrelated reason":              func(i *SecurityEventInput) { i.Reason = SecurityProviderDenied },
		"unrelated result":              func(i *SecurityEventInput) { i.Provider.Result = SecurityProviderResultDenied },
		"generic rejection":             func(i *SecurityEventInput) { i.Action = SecurityCaptchaReject },
		"binding mismatch":              func(i *SecurityEventInput) { i.Action = SecurityCaptchaBindingMismatch },
		"unregistered provider profile": func(i *SecurityEventInput) { i.Provider.Profile = "captcha.unregistered" },
		"incorrect provider version":    func(i *SecurityEventInput) { i.Provider.Version = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := input
			change(&candidate)
			if _, err := builder.Build(context.Background(), candidate); !errors.Is(err, ErrInvalidSecurityEvent) {
				t.Fatal("contradictory CAPTCHA replay metadata was accepted", err)
			}
		})
	}
}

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
