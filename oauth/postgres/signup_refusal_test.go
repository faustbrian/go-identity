package postgres

import (
	"context"
	"testing"
)

func TestSignupRefusalRetainsOnlyOriginalCallbackGeneration(t *testing.T) {
	start, out, request, now := signinCallbackInputFixture(t)
	start.service.config.IntentKey = [32]byte{99}
	stored, err := start.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := start.service.authenticateSigninCallback(context.Background(), request, stored, start.flow, out.StateProofCiphertext, now)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.destroy()
	command, err := start.service.signinCallbackCommand(context.Background(), request, flow, nil)
	if err != nil {
		t.Fatal(err)
	}
	owner := &signinCallbackPhase{service: &SigninCompletionService{start: start.service, signup: &signupState{}, profile: [32]byte{17}}, original: command, flow: flow, request: request}
	wire, err := owner.sealPreparationRefusal(context.Background(), 1, preparationRefusalSignupEmail)
	if err != nil {
		t.Fatal("seal definitive signup refusal", err)
	}
	refused, err := owner.RestoreOAuthSignupPreparationRefusal(context.Background(), command, 1, wire)
	if err != nil || !refused {
		t.Fatal("original signup refusal was not retained", err)
	}
	refused, err = owner.RestoreOAuthSignupPreparationRefusal(context.Background(), command, 2, wire)
	if err == nil || refused {
		t.Fatal("another generation adopted signup refusal")
	}
	owner.service.signup = nil
	refused, err = owner.RestoreOAuthSignupPreparationRefusal(context.Background(), command, 1, wire)
	if err == nil || refused {
		t.Fatal("ordinary signin adopted signup refusal")
	}
}
