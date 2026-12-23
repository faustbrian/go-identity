package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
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

func TestAccountRefusalSealsForExistingAccountSigninOnly(t *testing.T) {
	for _, tokenMode := range []bool{false, true} {
		p, out, r, now := signinCallbackModeFixture(t, tokenMode)
		p.service.config.IntentKey = [32]byte{99}
		stored, err := p.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
		if err != nil {
			t.Fatal(err)
		}
		var credential *oauth.TokenCredential
		var presentation *signinTokenPresentation
		if tokenMode {
			r = tokenCallbackRequest(t, r, r.Callback.Profile(), out.Binding.State)
			credential = &oauth.TokenCredential{IDToken: []byte("header.payload.signature"), Audience: "platform-client"}
			presentation = &signinTokenPresentation{credential: *credential, key: [32]byte{41}}
		}
		flow, err := p.service.authenticateSigninCallback(context.Background(), r, stored, p.flow, out.StateProofCiphertext, now)
		if err != nil {
			t.Fatal(err)
		}
		command, err := p.service.signinCallbackCommand(context.Background(), r, flow, presentation)
		if err != nil {
			t.Fatal(err)
		}
		owner := &signinCallbackPhase{service: &SigninCompletionService{start: p.service, profile: [32]byte{17}}, original: command, flow: flow, request: r, token: credential}
		wire, err := owner.refuseAccount(context.Background(), 1, identity.ForbiddenError{})
		if err != nil {
			t.Fatal("definite account answer was not sealed as a refusal", tokenMode, err)
		}
		if refused, err := owner.RestoreOAuthSignupPreparationRefusal(context.Background(), command, 1, wire); err != nil || !refused {
			t.Fatal("account refusal was not recognized", tokenMode, err)
		}
		if _, err := owner.refuseAccount(context.Background(), 1, identity.UnavailableError{}); !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("read outage became a definite refusal", tokenMode, err)
		}
		owner.service.signup = &signupState{}
		if _, err := owner.refuseAccount(context.Background(), 1, identity.ForbiddenError{}); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("signup composition sealed an existing-account refusal", tokenMode, err)
		}
		if refused, err := owner.RestoreOAuthSignupPreparationRefusal(context.Background(), command, 1, wire); err == nil || refused {
			t.Fatal("signup composition adopted an existing-account refusal", tokenMode)
		}
		flow.destroy()
	}
}
