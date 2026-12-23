package oauth_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

func TestTokenCallbackCarriesOnlyState(t *testing.T) {
	ctx := context.Background()
	callback, err := oauth.NewTokenCallback(queryProfile(), testNonce)
	if err != nil {
		t.Fatal(err)
	}
	if !callback.Token() || callback.Denied() {
		t.Fatal("token variant misidentified")
	}
	if _, ok := callback.Input(); ok {
		t.Fatal("token variant exposed code input")
	}
	if callback.UseDeniedState(ctx, func(context.Context, []byte) error { return nil }) == nil {
		t.Fatal("token variant lent denial state")
	}
	var lent []byte
	if err := callback.UseTokenState(ctx, func(_ context.Context, state []byte) error {
		lent = bytes.Clone(state)
		return nil
	}); err != nil || string(lent) != testNonce {
		t.Fatal("token state not lent exactly", err)
	}
	callback.Destroy()
	if callback.UseTokenState(ctx, func(context.Context, []byte) error { return nil }) == nil {
		t.Fatal("destroyed token state still lent")
	}
	if !callback.Token() {
		t.Fatal("variant metadata lost on Destroy")
	}
	parsed, err := oauth.ParseQueryCallback(ctx, queryResponse("code=original"), queryProfile())
	if err != nil {
		t.Fatal(err)
	}
	defer parsed.Destroy()
	if parsed.Token() || parsed.UseTokenState(ctx, func(context.Context, []byte) error { return nil }) == nil {
		t.Fatal("parsed callback treated as token variant")
	}
}

func TestTokenCallbackRefusesUnsupportedShapes(t *testing.T) {
	google := queryProfile()
	google.GoogleAccounts, google.Issuer = true, "https://accounts.google.com"
	invalid := queryProfile()
	invalid.NonceRequired = false
	for name, test := range map[string]struct {
		profile oauth.ProviderProfile
		state   string
	}{
		"short state":     {queryProfile(), testNonce[:42]},
		"padded state":    {queryProfile(), testNonce + "="},
		"empty state":     {queryProfile(), ""},
		"google accounts": {google, testNonce},
		"nonce optional":  {invalid, testNonce},
		"zero profile":    {oauth.ProviderProfile{}, testNonce},
	} {
		t.Run(name, func(t *testing.T) {
			if callback, err := oauth.NewTokenCallback(test.profile, test.state); err == nil || callback.Token() {
				t.Fatal("unsupported token callback accepted")
			}
		})
	}
}

func TestSigninCallbackRequestAcceptsExactlyOneVariant(t *testing.T) {
	start := signinStartRequest(t)
	callback, err := oauth.NewTokenCallback(queryProfile(), testNonce)
	if err != nil {
		t.Fatal(err)
	}
	defer callback.Destroy()
	request := oauth.SigninCallbackRequest{Callback: callback, TenantID: start.TenantID, FlowCookie: start.FlowCookie, Origin: start.Origin, Network: start.Network, Device: start.Device}
	if err := request.Validate(); err != nil {
		t.Fatal("token variant refused by signin callback", err)
	}
	link := oauth.CallbackRequest{Callback: callback, TenantID: start.TenantID, Session: start.FlowCookie, Origin: start.Origin, Network: start.Network}
	if err := link.Validate(); err != nil {
		t.Fatal("account-link callback refused the direct-token variant LinkToken builds", err)
	}
	if (oauth.CallbackRequest{TenantID: start.TenantID, Session: start.FlowCookie, Origin: start.Origin, Network: start.Network}).Validate() == nil {
		t.Fatal("account-link callback accepted no variant")
	}
}

func TestSigninTokenRequestShapeAndRedaction(t *testing.T) {
	start := signinStartRequest(t)
	token := []byte("header.payload.signature")
	request := oauth.SigninTokenRequest{TenantID: start.TenantID, Provider: start.Provider, State: testNonce, Credential: oauth.TokenCredential{IDToken: token, Audience: "platform-client"}, IdempotencyKey: start.IdempotencyKey, FlowCookie: start.FlowCookie, Origin: start.Origin, Network: start.Network, Device: start.Device}
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*oauth.SigninTokenRequest){
		"provider":        func(r *oauth.SigninTokenRequest) { r.Provider = "" },
		"state":           func(r *oauth.SigninTokenRequest) { r.State = testNonce[:42] },
		"empty token":     func(r *oauth.SigninTokenRequest) { r.Credential.IDToken = nil },
		"oversize token":  func(r *oauth.SigninTokenRequest) { r.Credential.IDToken = make([]byte, 16<<10+1) },
		"audience":        func(r *oauth.SigninTokenRequest) { r.Credential.Audience = "" },
		"device":          func(r *oauth.SigninTokenRequest) { r.Device = "" },
		"cookie":          func(r *oauth.SigninTokenRequest) { r.FlowCookie = auth.BearerCredential{} },
		"origin":          func(r *oauth.SigninTokenRequest) { r.Origin += "/" },
		"idempotency key": func(r *oauth.SigninTokenRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := request
			change(&changed)
			if changed.Validate() == nil {
				t.Fatal("unsupported signin-token shape admitted")
			}
		})
	}
	if _, err := json.Marshal(request); err == nil {
		t.Fatal("signin-token custody serialized")
	}
	if text := fmt.Sprintf("%#v %s %v", request, request, request); strings.Contains(text, string(token)) || strings.Contains(text, testNonce) || strings.Contains(text, start.FlowCookie.Token()) {
		t.Fatal("signin-token custody disclosed")
	}
}

func TestStartResultRedactsTokenModeSecrets(t *testing.T) {
	result := oauth.SigninStartResult{State: testNonce, Nonce: "nonce-" + testNonce, TransactionID: "transaction"}
	if text := fmt.Sprintf("%#v %s %v", result, result, result); strings.Contains(text, testNonce) {
		t.Fatal("token-mode start secrets disclosed")
	}
	if _, err := json.Marshal(result); err == nil {
		t.Fatal("token-mode start result serialized")
	}
}

func TestAcceptsTokenCredentialsRequiresPlatformAudience(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if tokenCredentialProvider(t, key).AcceptsTokenCredentials() {
		t.Fatal("provider without platform audiences accepts token credentials")
	}
	if !tokenCredentialProvider(t, key, "platform-client").AcceptsTokenCredentials() {
		t.Fatal("configured platform audience not reported")
	}
	var zero *oauth.OIDCProvider
	if zero.AcceptsTokenCredentials() {
		t.Fatal("nil provider accepts token credentials")
	}
}

func TestSigninTokenReplayedErrorIsTyped(t *testing.T) {
	var err error = oauth.SigninTokenReplayedError{}
	var replayed oauth.SigninTokenReplayedError
	if !errors.As(fmt.Errorf("wrapped: %w", err), &replayed) || strings.Contains(err.Error(), "token=") {
		t.Fatal("replayed outcome is not a typed redacted error")
	}
}

func TestLinkTokenRequestShapeAndRedaction(t *testing.T) {
	start := linkStartRequest(t)
	token := []byte("header.payload.signature")
	request := oauth.LinkTokenRequest{TenantID: start.TenantID, Provider: start.Provider, State: testNonce, Credential: oauth.TokenCredential{IDToken: token, Audience: "platform-client"}, IdempotencyKey: start.IdempotencyKey, Session: start.Session, CSRFToken: start.CSRFToken, Origin: start.Origin, Network: start.Network}
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*oauth.LinkTokenRequest){
		"provider":        func(r *oauth.LinkTokenRequest) { r.Provider = "" },
		"state":           func(r *oauth.LinkTokenRequest) { r.State = testNonce[:42] },
		"empty token":     func(r *oauth.LinkTokenRequest) { r.Credential.IDToken = nil },
		"oversize token":  func(r *oauth.LinkTokenRequest) { r.Credential.IDToken = make([]byte, 16<<10+1) },
		"audience":        func(r *oauth.LinkTokenRequest) { r.Credential.Audience = "" },
		"csrf":            func(r *oauth.LinkTokenRequest) { r.CSRFToken = session.CSRFToken{} },
		"idempotency key": func(r *oauth.LinkTokenRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
		"session":         func(r *oauth.LinkTokenRequest) { r.Session = auth.BearerCredential{} },
		"origin":          func(r *oauth.LinkTokenRequest) { r.Origin += "/" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := request
			change(&changed)
			if changed.Validate() == nil {
				t.Fatal("unsupported link-token shape admitted")
			}
		})
	}
	if _, err := json.Marshal(request); err == nil {
		t.Fatal("link-token custody serialized")
	}
	if text := fmt.Sprintf("%#v %s %v", request, request, request); strings.Contains(text, string(token)) || strings.Contains(text, testNonce) || strings.Contains(text, start.Session.Token()) {
		t.Fatal("link-token custody disclosed")
	}
	var replayed oauth.LinkTokenReplayedError
	if !errors.As(fmt.Errorf("wrapped: %w", oauth.LinkTokenReplayedError{}), &replayed) || errors.As(oauth.LinkTokenReplayedError{}, new(oauth.SigninTokenReplayedError)) {
		t.Fatal("link-token replay is not its own typed outcome")
	}
}
