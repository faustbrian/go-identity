package captcha_test

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/captcha"
)

func TestNeutralFailurePreservesCallerBindingWhenProviderReturnsForeignScope(t *testing.T) {
	for _, scenario := range []struct {
		name                                   string
		foreignFlow, foreignCommand, cancelled bool
	}{
		{name: "foreign-tenant-flow", foreignFlow: true},
		{name: "foreign-command", foreignCommand: true},
		{name: "cancelled-foreign-scope", foreignFlow: true, foreignCommand: true, cancelled: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			config := profile()
			input := request(t)
			bindings, err := input.Flow.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			bindings.Tenant = "foreign-tenant"
			foreignFlow, err := risk.NewFlowContext(bindings)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			providerResult := solved(config, input)
			providerResult.Evidence.Turnstile.CData = captcha.OptionalString{Available: true, Value: "synthetic-native-fact"}
			if scenario.foreignFlow {
				providerResult.Flow = foreignFlow
			}
			if scenario.foreignCommand {
				providerResult.CommandID = "AgICAgICAgICAgICAgICAg"
			}
			verifier, err := captcha.New(config, providerFunc(func(context.Context, captcha.VerifyRequest) (captcha.ProviderResult, error) {
				if scenario.cancelled {
					cancel()
				}
				return providerResult, nil
			}))
			if err != nil {
				t.Fatal(err)
			}

			result, err := verifier.Verify(ctx, input)
			wantCause, wantOutcome := captcha.ErrBindingMismatch, captcha.OutcomeBindingMismatch
			if scenario.cancelled {
				wantCause, wantOutcome = context.Canceled, captcha.OutcomeCancelled
			}
			if !errors.Is(err, wantCause) || result.Outcome != wantOutcome || !result.ExpiresAt.IsZero() {
				t.Fatal("foreign provider scope produced usable evidence or lost its failure classification", err)
			}
			if result.CommandID != input.CommandID || result.Flow != input.Flow {
				t.Fatal("failed verification replaced the caller's trusted command or tenant flow with provider scope")
			}
			if result.Evidence.Turnstile == nil || result.Evidence.Turnstile.CData != providerResult.Evidence.Turnstile.CData || result.Evidence.Turnstile == providerResult.Evidence.Turnstile {
				t.Fatal("failure discarded or borrowed native provider attribution")
			}
			if scenario.foreignFlow && providerResult.Flow != foreignFlow || scenario.foreignCommand && providerResult.CommandID != "AgICAgICAgICAgICAgICAg" || string(input.Token) != "synthetic-token" {
				t.Fatal("failure mutated provider facts or caller token custody")
			}
		})
	}
}
