package onetap_test

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
)

func TestAssertionCallbackBindsGenericIssuerAndOriginalBrowser(t *testing.T) {
	f := newProviderFixture(t)
	provider, err := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: "test-issuer", Version: 7, Issuer: "https://issuer.example", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", RedirectURI: "https://app.test/callback", ClientID: "test-client", ClientAuthentication: oauth.PublicClient, Scopes: []string{"openid"}, Algorithms: []string{"RS256"}, KeySet: f.keys, Clock: fixedClock{now}, ClockSkew: time.Second, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	config := onetap.AssertionConfig{Provider: provider, TenantID: f.config.TenantID, Origin: f.config.Origin, PolicyID: f.config.PolicyID, PolicyVersion: f.config.PolicyVersion, Clock: f.config.Clock}
	validator, err := onetap.NewAssertionValidator(config)
	if err != nil {
		t.Fatal(err)
	}
	legacy := f.config
	legacy.Provider = provider
	if _, err := onetap.NewProviderBoundValidator(legacy); err == nil {
		t.Fatal("existing Google constructor silently admitted a generic issuer")
	}
	original := f.original
	original.Provider.ProviderID, original.Provider.ClientID = provider.ID(), provider.Profile().ClientID
	binding := providerBinding(t, original)
	claims := f.claims()
	claims["iss"], claims["aud"], claims["sub"] = provider.Profile().Issuer, provider.Profile().ClientID, "stable-generic-subject"
	callback := onetap.AssertionCallback{Origin: config.Origin, CSRFCookies: []string{"browser-csrf"}, CSRFBody: []string{"browser-csrf"}, Assertion: oauth.SignedAssertion{IDToken: sign(t, f.key, claims)}}
	got, err := validator.Validate(context.Background(), binding, callback)
	if err != nil || got.Identity().ProviderID() != provider.ID() || got.Identity().Issuer() != claims["iss"] || got.Identity().Subject() != claims["sub"] {
		t.Fatal("generic assertion did not retain exact issuer evidence", err)
	}
	retained, err := got.Original()
	want, _ := binding.Transaction.ProviderBindings()
	if err != nil || retained != want {
		t.Fatal("generic assertion changed original browser or Remember policy")
	}
	before := f.keys.calls.Load()
	callback.CSRFBody = []string{"foreign-csrf"}
	got, err = validator.Validate(context.Background(), binding, callback)
	assertProviderFailure(t, got, err, onetap.Denied)
	if f.keys.calls.Load() != before {
		t.Fatal("CSRF denial entered signed assertion verification")
	}
	callback.CSRFBody = callback.CSRFCookies
	claims["aud"] = "foreign-client"
	callback.Assertion.IDToken = sign(t, f.key, claims)
	got, err = validator.Validate(context.Background(), binding, callback)
	assertProviderFailure(t, got, err, onetap.InvalidProof)
}
