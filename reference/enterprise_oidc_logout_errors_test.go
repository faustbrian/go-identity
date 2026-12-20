package reference_test

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"

	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oidc"
)

// A deployment can opt into a closed provider-error category without showing
// provider-controlled text or interpreting the return as proof of revocation.
// Native logout still owns durable state, admission and local revocation.
func ExampleEnterpriseOIDCLogoutConfiguration_providerError() {
	selected := reference.EnterpriseOIDCLogoutConfiguration{
		EndSessionEndpoint:     "https://enterprise.example/end-session",
		FinalRedirectAllowlist: []string{"https://identity.example/logged-out"},
	}
	profile, err := oidc.NewRPLogoutProfile(oidc.RPLogoutProfileConfig{
		Issuer: "https://enterprise.example", ClientID: "registered-client",
		EndSessionEndpoint: selected.EndSessionEndpoint,
		CallbackURI:        "https://identity.example/sso/oidc/provider/logout/callback",
	})
	if err != nil {
		return
	}
	// Illustrative state only: the native owner supplies its sealed original
	// random state and must still consume it once and enforce its lifetime.
	state := oidc.NewRPLogoutState([32]byte{1})
	callback, err := oidc.ParseRPLogoutCallback(url.Values{
		"state": {state.Encode()}, "error": {"access_denied"},
		"error_description": {"provider-controlled text is never shown"},
	}.Encode())
	if err != nil {
		return
	}
	err = callback.ProviderErrorFor(context.Background(), profile, state, "https://identity.example/sso/oidc/provider/logout/callback")
	if provider, ok := errors.AsType[*oidc.RPLogoutProviderError](err); ok && provider.Kind() == oidc.RPLogoutProviderDenied {
		fmt.Println("Provider logout was declined; the local session remains signed out.")
	}
	// Output: Provider logout was declined; the local session remains signed out.
}

func TestEnterpriseOIDCLogoutConsumerRequiresOriginalState(t *testing.T) {
	profile, err := oidc.NewRPLogoutProfile(oidc.RPLogoutProfileConfig{
		Issuer: "https://enterprise.example", ClientID: "registered-client",
		EndSessionEndpoint: "https://enterprise.example/end-session",
		CallbackURI:        "https://identity.example/sso/oidc/provider/logout/callback",
	})
	if err != nil {
		t.Fatal(err)
	}
	state := oidc.NewRPLogoutState([32]byte{1})
	callback, err := oidc.ParseRPLogoutCallback("state=" + state.Encode() + "&error=access_denied")
	if err != nil {
		t.Fatal(err)
	}
	err = callback.ProviderErrorFor(t.Context(), profile, oidc.NewRPLogoutState([32]byte{2}), "https://identity.example/sso/oidc/provider/logout/callback")
	if !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("foreign state acquired a provider error category", err)
	}
	if _, ok := errors.AsType[*oidc.RPLogoutProviderError](err); ok {
		t.Fatal("foreign state reached consumer-facing provider messaging")
	}
	success, err := oidc.ParseRPLogoutCallback("state=" + state.Encode())
	if err != nil || success.ProviderErrorFor(t.Context(), profile, state, "https://identity.example/sso/oidc/provider/logout/callback") != nil {
		t.Fatal("successful original return acquired consumer-facing error messaging", err)
	}
}
