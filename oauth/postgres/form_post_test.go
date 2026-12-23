package postgres

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"math"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestFormPostResponseModeIsSigninOnly(t *testing.T) {
	for _, operation := range []string{"identity.oauth.signin-start", "identity.account.link-start", "identity.oauth.reauthentication-start"} {
		if !rpResponseMode("query", operation) {
			t.Fatalf("query refused for %s", operation)
		}
		if rpResponseMode("form_post", operation) != (operation == "identity.oauth.signin-start") {
			t.Fatalf("form_post admission wrong for %s", operation)
		}
	}
	for _, mode := range []string{"", "fragment", "FORM_POST"} {
		if rpResponseMode(mode, "identity.oauth.signin-start") {
			t.Fatalf("%q admitted", mode)
		}
	}
}

func TestFormPostMigrationSplitsValidationFromTheLockingStep(t *testing.T) {
	steps, err := (FormPostMigrationSource{Schema: "identity_social", Version: 7}).Load(context.Background())
	if err != nil || len(steps) != 2 || steps[0].Version() != migrations.Version(7) || steps[1].Version() != migrations.Version(8) {
		t.Fatal("form_post migration", err)
	}
	add, validate := steps[0].UpSQL(), steps[1].UpSQL()
	for _, want := range []string{"SET LOCAL lock_timeout='2s'", "NOT VALID", "operation='identity.oauth.signin-start'", "DROP CONSTRAINT transactions_response_mode_check", `"identity_social".transactions`} {
		if !strings.Contains(add, want) {
			t.Fatalf("adding step lacks %q", want)
		}
	}
	if strings.Contains(add, "VALIDATE") {
		t.Fatal("the locking step also scans the table")
	}
	if !strings.Contains(validate, "VALIDATE CONSTRAINT transactions_response_mode_form_post_check") || strings.Contains(validate, "DROP") || strings.Contains(validate, "ADD") {
		t.Fatal("validation step is not validation alone")
	}
	for name, source := range map[string]FormPostMigrationSource{"no version": {Schema: "identity_social"}, "bad schema": {Schema: "bad-schema", Version: 1}, "no room for the second step": {Schema: "identity_social", Version: migrations.Version(math.MaxInt64)}} {
		if _, err := source.Load(context.Background()); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func formPostServiceProfile(p oauth.ProviderProfile) oauth.ProviderProfile {
	p.ResponseMode = "form_post"
	p.RedirectURI = "https://app.example/v1/oauth/callback/form-post"
	return p
}

// A form_post provider is signin-only: token and popup starts and link
// starts refuse it before any IO, while an ordinary start reaches IO.
func TestFormPostProviderRefusesOtherModes(t *testing.T) {
	p := signinOutputFixture(t)
	s := p.service
	s.config.Origin = p.request.Origin
	s.config.CallbackAllowlist = []string{"https://app.example/complete"}
	query := s.profiles[string(p.request.Provider)]
	// A token-capable provider with this ID, so the token row reaches the
	// form_post check rather than failing for lack of a token verifier.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: query.ID, Version: 1, Issuer: "https://issuer.example", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", RedirectURI: "https://app.example/callback", ClientID: "client", ClientAuthentication: oauth.PublicClient, Scopes: []string{"openid"}, Algorithms: []string{"ES256"}, KeySet: &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, Timeout: time.Second, PlatformAudiences: []string{"com.example.ios"}})
	if err != nil {
		t.Fatal(err)
	}
	defer verifier.Close()
	if s.providers, err = oauth.NewProviderRegistry(verifier); err != nil {
		t.Fatal(err)
	}
	ack := popupAcknowledgement(t, 7)
	modes := map[string]func(*oauth.SigninStartRequest){
		"token mode": func(r *oauth.SigninStartRequest) { r.TokenMode = true },
		"popup mode": func(r *oauth.SigninStartRequest) { r.Popup = ack.Commitment() },
	}
	profileRefusal := func(err error) bool {
		var invalid identity.InvalidInputError
		return errors.As(err, &invalid) && invalid.Field == "oauth_signin_profile"
	}
	// Control: on the query provider both modes pass the profile check and
	// only fail later, at IO this fixture does not provide.
	for name, change := range modes {
		r := p.request
		change(&r)
		if _, err := s.SigninStart(context.Background(), r); profileRefusal(err) {
			t.Fatalf("control: %s refused on a query provider: %v", name, err)
		}
	}
	profile := formPostServiceProfile(query)
	s.profiles[profile.ID] = profile
	for name, change := range modes {
		r := p.request
		change(&r)
		if _, err := s.SigninStart(context.Background(), r); !profileRefusal(err) {
			t.Fatalf("%s on a form_post provider: %v", name, err)
		}
	}
	scopes, err := oauth.NewScopeSet(profile.Scopes)
	if err != nil {
		t.Fatal(err)
	}
	link := &LinkService{config: func() LinkServiceConfig {
		return LinkServiceConfig{Origin: p.request.Origin, CallbackAllowlist: []string{"https://app.example/complete"}}
	}}
	callback, err := oauth.NewValidatedCallbackURL("https://app.example/complete", []string{"https://app.example/complete"})
	if err != nil {
		t.Fatal(err)
	}
	request := oauth.LinkStartRequest{Origin: p.request.Origin, Scopes: scopes, Callback: callback, ErrorCallback: callback}
	if !link.validStartRequest(request, query) {
		t.Fatal("control: a query link start was refused")
	}
	if link.validStartRequest(request, profile) {
		t.Fatal("a link start accepted a form_post provider")
	}
}

// The frozen response mode keeps query and form_post callbacks apart both
// ways at the stored-transaction authentication.
func TestFormPostAndQueryCallbacksCannotCompleteEachOther(t *testing.T) {
	for _, test := range []struct {
		name                string
		formPostTransaction bool
		formPostCallback    bool
	}{
		{"query transaction by query callback", false, false},
		{"query transaction by form_post callback", false, true},
		{"form_post transaction by form_post callback", true, true},
		{"form_post transaction by query callback", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := signinOutputFixture(t)
			if test.formPostTransaction {
				id := p.input.Provider
				p.service.profiles[id] = formPostServiceProfile(p.service.profiles[id])
			}
			_, out, r, now := signinCallbackModesFixtureFrom(t, p, false, nil)
			// The callback's profile is the configured one in the other mode
			// when it crosses modes, so only the mode differs.
			profile := r.Callback.Profile()
			values := url.Values{"code": {"provider-code"}, "state": {out.Binding.State}, "iss": {profile.Issuer}}
			var callback oauth.Callback
			var err error
			if test.formPostCallback {
				values.Set("id_token", "a.b.c")
				if !test.formPostTransaction {
					profile.ResponseMode = "form_post"
				}
				callback, err = oauth.ParseFormPostCallback(context.Background(), values.Encode(), profile)
			} else {
				if test.formPostTransaction {
					profile.ResponseMode = "query"
				}
				callback, err = oauth.ParseQueryCallback(context.Background(), values.Encode(), profile)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer callback.Destroy()
			r.Callback = callback
			stored, err := p.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
			if err != nil {
				t.Fatal(err)
			}
			flow, err := p.service.authenticateSigninCallback(context.Background(), r, stored, p.flow, out.StateProofCiphertext, now)
			defer flow.destroy()
			if admitted := err == nil; admitted != (test.formPostTransaction == test.formPostCallback) {
				t.Fatal("cross-mode admission mismatch", err)
			}
		})
	}
}

// The public rate source takes only public request shapes: a form_post
// callback is refused at entry, before any lookup, and is attributed only
// through FormPostCallbackRateSource.
func TestSigninCallbackRateSourceRefusesTheFormPostShape(t *testing.T) {
	p := signinOutputFixture(t)
	id := p.input.Provider
	p.service.profiles[id] = formPostServiceProfile(p.service.profiles[id])
	_, _, r, _ := signinCallbackModesFixtureFrom(t, p, false, nil)
	if !r.Callback.FormPost() {
		t.Fatal("fixture did not parse a form_post callback")
	}
	_, err := p.service.SigninCallbackRateSource(context.Background(), r)
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "oauth_signin_callback" {
		t.Fatal("public rate source accepted a form_post callback", err)
	}
}
