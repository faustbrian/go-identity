package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
)

// The redirect intent must stay byte-identical to the frame used before token
// mode existed, so committed idempotency keys keep resolving after upgrade.
func TestSigninStartRedirectIntentUnchangedAndTokenModeBound(t *testing.T) {
	p := signinOutputFixture(t)
	p.service.config.IntentKey = [32]byte{7}
	redirect, err := p.requestIntent()
	if err != nil {
		t.Fatal(err)
	}
	r := p.request
	callback, failure := r.Callback.URL(), r.ErrorCallback.URL()
	caller := r.Caller.Clone()
	caller.Request.Environment.Time = time.Time{}
	legacy, err := json.Marshal(struct {
		Flow                      [32]byte
		Provider, Callback, Error string
		Scopes                    []string
		Caller                    authorization.DecisionContext
		Origin, Network, Device   string
	}{p.flowSum, string(r.Provider), callback.String(), failure.String(), r.Scopes.Values(), caller, r.Origin, r.Network, r.Device})
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, p.service.config.IntentKey[:])
	_, _ = mac.Write([]byte("identity-oauth-signin-start-intent-v1\x00"))
	_, _ = mac.Write(legacy)
	want, err := identity.NewRequestIntent([]identity.FeatureField{{Name: "profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.service.profile[:]}}, {Name: "input", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: mac.Sum(nil)}}})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := redirect.Fields()
	expected, _ := want.Fields()
	if !reflect.DeepEqual(got, expected) {
		t.Fatal("redirect start intent changed")
	}
	p.request.TokenMode = true
	token, err := p.requestIntent()
	if err != nil {
		t.Fatal(err)
	}
	tokenFields, _ := token.Fields()
	if reflect.DeepEqual(tokenFields, got) {
		t.Fatal("token mode is not bound into the start intent")
	}
}

func TestSigninStartRedirectInputOmitsTokenMode(t *testing.T) {
	p := signinOutputFixture(t)
	redirect, err := json.Marshal(*p.input)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(redirect, []byte("TokenMode")) {
		t.Fatal("redirect start input changed its stored bytes")
	}
	input := *p.input
	input.TokenMode = true
	token, err := json.Marshal(input)
	if err != nil || !bytes.Contains(token, []byte(`"TokenMode":true`)) {
		t.Fatal("token mode not retained in stored start input", err)
	}
}

func tokenCallbackRequest(t *testing.T, r oauth.SigninCallbackRequest, profile oauth.ProviderProfile, state string) oauth.SigninCallbackRequest {
	t.Helper()
	callback, err := oauth.NewTokenCallback(profile, state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(callback.Destroy)
	r.Callback = callback
	return r
}

func TestSigninTransactionModesCannotCompleteEachOther(t *testing.T) {
	for _, test := range []struct {
		name               string
		tokenMode, viaCode bool
		admitted           bool
	}{
		{"redirect transaction by callback", false, true, true},
		{"redirect transaction by token", false, false, false},
		{"token transaction by token", true, false, true},
		{"token transaction by callback", true, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, out, r, now := signinCallbackModeFixture(t, test.tokenMode)
			stored, err := p.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
			if err != nil {
				t.Fatal(err)
			}
			if !test.viaCode {
				r = tokenCallbackRequest(t, r, r.Callback.Profile(), out.Binding.State)
			}
			flow, err := p.service.authenticateSigninCallback(context.Background(), r, stored, p.flow, out.StateProofCiphertext, now)
			defer flow.destroy()
			if (err == nil) != test.admitted {
				t.Fatal("cross-mode admission mismatch", err)
			}
		})
	}
}

func TestSigninTokenCommandBindsPresentedToken(t *testing.T) {
	p, out, r, now := signinCallbackModeFixture(t, true)
	p.service.config.IntentKey = [32]byte{99}
	stored, err := p.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	r = tokenCallbackRequest(t, r, r.Callback.Profile(), out.Binding.State)
	flow, err := p.service.authenticateSigninCallback(context.Background(), r, stored, p.flow, out.StateProofCiphertext, now)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.destroy()
	credential := oauth.TokenCredential{IDToken: []byte("header.payload.signature"), Audience: "platform-client"}
	command, err := p.service.signinCallbackCommand(context.Background(), r, flow, &signinTokenPresentation{credential: credential, key: [32]byte{41}})
	if err != nil {
		t.Fatal(err)
	}
	feature, ok := command.Feature()
	if !ok || feature.Binding.CommandID != out.Binding.CallbackCommandID || feature.Binding.UserID != "" || feature.Operation != signinCallbackOperation() {
		t.Fatal("token command replaced original callback custody")
	}
	replayed, err := p.service.signinCallbackCommand(context.Background(), r, flow, &signinTokenPresentation{credential: credential, key: [32]byte{41}})
	again, _ := replayed.Feature()
	if err != nil || again.Binding != feature.Binding || !sameRPFields(again.Fields, feature.Fields) {
		t.Fatal("identical token did not reproduce the original command", err)
	}
	for name, other := range map[string]oauth.TokenCredential{
		"other token":    {IDToken: []byte("header.payload.other"), Audience: credential.Audience},
		"other audience": {IDToken: credential.IDToken, Audience: "other-client"},
	} {
		t.Run(name, func(t *testing.T) {
			changed, err := p.service.signinCallbackCommand(context.Background(), r, flow, &signinTokenPresentation{credential: other, key: [32]byte{41}})
			if err != nil {
				t.Fatal(err)
			}
			a, _ := changed.Feature()
			if a.Binding != feature.Binding || sameRPFields(a.Fields, feature.Fields) {
				t.Fatal("presented token not bound into the command intent")
			}
		})
	}
	otherKey, err := p.service.signinCallbackCommand(context.Background(), r, flow, &signinTokenPresentation{credential: credential, key: [32]byte{42}})
	if err != nil {
		t.Fatal(err)
	}
	if k, _ := otherKey.Feature(); sameRPFields(k.Fields, feature.Fields) {
		t.Fatal("idempotency key not bound into the command intent")
	}
	if _, err := p.service.signinCallbackCommand(context.Background(), r, flow, nil); err == nil {
		t.Fatal("token callback built a command without its credential")
	}
}

func TestSigninCallbackCommandRefusesCredentialForRedirect(t *testing.T) {
	p, out, r, now := signinCallbackInputFixture(t)
	p.service.config.IntentKey = [32]byte{99}
	stored, err := p.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := p.service.authenticateSigninCallback(context.Background(), r, stored, p.flow, out.StateProofCiphertext, now)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.destroy()
	credential := oauth.TokenCredential{IDToken: []byte("header.payload.signature"), Audience: "platform-client"}
	if _, err := p.service.signinCallbackCommand(context.Background(), r, flow, &signinTokenPresentation{credential: credential, key: [32]byte{41}}); err == nil {
		t.Fatal("redirect callback command accepted a presented token")
	}
}

func TestSigninTokenRefusesProvidersWithoutTokenCredentials(t *testing.T) {
	p, out, r, _ := signinCallbackModeFixture(t, true)
	profile := r.Callback.Profile()
	if p.service.acceptsTokenCredentials(profile) {
		t.Fatal("provider without a token verifier selected token mode")
	}
	completion := &SigninCompletionService{start: p.service}
	request := oauth.SigninTokenRequest{TenantID: r.TenantID, Provider: oauth.ProviderID(profile.ID), State: out.Binding.State, Credential: oauth.TokenCredential{IDToken: []byte("header.payload.signature"), Audience: "platform-client"}, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device}
	var invalid identity.InvalidInputError
	if _, err := completion.SigninToken(context.Background(), request); !errors.As(err, &invalid) {
		t.Fatal("signin-token reached a provider without token credentials", err)
	}
}

func TestSigninTokenRefusalSealsOnlyForTokenTransactions(t *testing.T) {
	p, out, r, now := signinCallbackModeFixture(t, true)
	p.service.config.IntentKey = [32]byte{99}
	stored, err := p.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	r = tokenCallbackRequest(t, r, r.Callback.Profile(), out.Binding.State)
	flow, err := p.service.authenticateSigninCallback(context.Background(), r, stored, p.flow, out.StateProofCiphertext, now)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.destroy()
	credential := oauth.TokenCredential{IDToken: []byte("header.payload.signature"), Audience: "platform-client"}
	command, err := p.service.signinCallbackCommand(context.Background(), r, flow, &signinTokenPresentation{credential: credential, key: [32]byte{41}})
	if err != nil {
		t.Fatal(err)
	}
	owner := &signinCallbackPhase{service: &SigninCompletionService{start: p.service, profile: [32]byte{17}}, original: command, flow: flow, request: r, token: &credential}
	if _, err := owner.sealPreparationRefusal(context.Background(), 1, preparationRefusalSignupEmail); err == nil {
		t.Fatal("token signin sealed a signup refusal")
	}
	wire, err := owner.sealPreparationRefusal(context.Background(), 1, preparationRefusalToken)
	if err != nil {
		t.Fatal("seal refused token", err)
	}
	if refused, err := owner.RestoreOAuthSignupPreparationRefusal(context.Background(), command, 1, wire); err != nil || !refused {
		t.Fatal("refused token was not recognized as a definite refusal", err)
	}
	if refused, err := owner.RestoreOAuthSignupPreparationRefusal(context.Background(), command, 2, wire); err == nil || refused {
		t.Fatal("another generation adopted the token refusal")
	}
	owner.token = nil
	if refused, err := owner.RestoreOAuthSignupPreparationRefusal(context.Background(), command, 1, wire); err == nil || refused {
		t.Fatal("redirect signin adopted a token refusal")
	}
}

func TestSigninCallbackRefusesTokenVariant(t *testing.T) {
	p, out, r, _ := signinCallbackModeFixture(t, true)
	r = tokenCallbackRequest(t, r, r.Callback.Profile(), out.Binding.State)
	var invalid identity.InvalidInputError
	if _, err := (&SigninCompletionService{start: p.service}).Callback(context.Background(), r); !errors.As(err, &invalid) {
		t.Fatal("redirect callback accepted a direct-token variant", err)
	}
}
