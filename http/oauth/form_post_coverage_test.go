package oauthhttp_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// Both form_post handlers refuse incomplete or inconsistent configuration.
func TestFormPostHandlersRefuseIncompleteConfiguration(t *testing.T) {
	for name, edit := range map[string]func(*oauthhttp.FormPostCallbackConfig){
		"no owners":      func(c *oauthhttp.FormPostCallbackConfig) { c.Complete, c.Link = nil, nil },
		"no rate":        func(c *oauthhttp.FormPostCallbackConfig) { c.Rate = nil },
		"no clock":       func(c *oauthhttp.FormPostCallbackConfig) { c.Now = nil },
		"no audience":    func(c *oauthhttp.FormPostCallbackConfig) { c.Audience = "" },
		"no duration":    func(c *oauthhttp.FormPostCallbackConfig) { c.MaximumDuration = 0 },
		"query provider": func(c *oauthhttp.FormPostCallbackConfig) { c.Provider.ResponseMode = "query" },
		"bad callback":   func(c *oauthhttp.FormPostCallbackConfig) { c.CallbackAllowlist = []string{"not a url"} },
		"foreign callback": func(c *oauthhttp.FormPostCallbackConfig) {
			c.CallbackAllowlist = []string{"https://evil.example/complete"}
		},
		"unnamed session": func(c *oauthhttp.FormPostCallbackConfig) { c.Cookie = session.CookiePolicy{} },
		"unnamed csrf":    func(c *oauthhttp.FormPostCallbackConfig) { c.CSRFCookie = session.CSRFCookiePolicy{} },
		"no network":      func(c *oauthhttp.FormPostCallbackConfig) { c.Network = identityhttp.NetworkConfig{} },
	} {
		t.Run("post "+name, func(t *testing.T) {
			config, _, _ := formPostLinkFixture(t)
			c := *config.FormPostCallback
			edit(&c)
			if _, err := oauthhttp.NewFormPostCallbackHandler(c); err == nil {
				t.Fatal("an incomplete form-post callback was admitted")
			}
		})
	}
	for name, edit := range map[string]func(*oauthhttp.Config){
		"query owner too":  func(c *oauthhttp.Config) { c.Callback = &callbackProbe{} },
		"signin selected":  func(c *oauthhttp.Config) { c.Signin = &oauthhttp.SigninCallbackConfig{} },
		"no rate":          func(c *oauthhttp.Config) { c.Rate = nil },
		"no clock":         func(c *oauthhttp.Config) { c.Now = nil },
		"token mode":       func(c *oauthhttp.Config) { c.LinkTokenMode = true },
		"no callbacks":     func(c *oauthhttp.Config) { c.CallbackAllowlist = nil },
		"no provider":      func(c *oauthhttp.Config) { c.Provider.ID = "" },
		"other redirect":   func(c *oauthhttp.Config) { c.Provider.RedirectURI = "https://app.example/elsewhere" },
		"bad callback":     func(c *oauthhttp.Config) { c.CallbackAllowlist = []string{"not a url"} },
		"foreign callback": func(c *oauthhttp.Config) { c.CallbackAllowlist = []string{"https://evil.example/complete"} },
		"unnamed session":  func(c *oauthhttp.Config) { c.Cookie = session.CookiePolicy{} },
		"no network":       func(c *oauthhttp.Config) { c.Network = identityhttp.NetworkConfig{} },
	} {
		t.Run("get "+name, func(t *testing.T) {
			config, _, _ := formPostLinkFixture(t)
			c := *config.Callback
			edit(&c)
			if _, err := oauthhttp.NewCallbackHandler(c); err == nil {
				t.Fatal("an incomplete form_post link callback was admitted")
			}
		})
	}
}

// The form-post callback refuses requests for another host, with browser
// credentials in headers or with an empty body, before attribution.
func TestFormPostCallbackRefusesForeignOrCredentialBearingRequests(t *testing.T) {
	for name, mutate := range map[string]func(*http.Request){
		"foreign host":  func(r *http.Request) { r.Host = "other.example" },
		"csrf header":   func(r *http.Request) { r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43)) },
		"authorization": func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") },
	} {
		t.Run(name, func(t *testing.T) {
			config, signin, link := formPostLinkFixture(t)
			w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), mutate))
			requireRefusal(t, w, map[string]int{"foreign host": 403, "csrf header": 400, "authorization": 400}[name])
			if signin.sources != 0 || link.transactions != 0 {
				t.Fatal("the request reached attribution", w.Code)
			}
		})
	}
	config, signin, link := formPostLinkFixture(t)
	empty := formPostRequest(t, formPostSuccess(), nil)
	empty.Body, empty.ContentLength = http.NoBody, 0
	if w := serveFormPost(t, config, empty); w.Code != http.StatusBadRequest || signin.sources != 0 || link.transactions != 0 {
		t.Fatal("an empty form reached attribution", w.Code)
	}
}

// Signin at the form-post callback maps its native refusals and a result
// without a redirect, and admits only its own provider.
func TestFormPostSigninOutcomesAndAdmission(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"conflict":     {identity.ConflictError{}, http.StatusConflict},
		"rate limited": {identityhttp.ErrRateLimited, http.StatusTooManyRequests},
		"refused":      {oauthFailure(t, oauth.InvalidProof), http.StatusForbidden},
		"invalid":      {oauthFailure(t, oauth.InvalidInput), http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			config, owner, _ := formPostFixture(t)
			owner.err = tc.err
			if w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), nil)); w.Code != tc.status || len(w.Result().Cookies()) != 0 {
				t.Fatal("the signin refusal was not mapped", w.Code)
			}
		})
	}
	config, owner, _ := formPostFixture(t)
	owner.result = oauth.SigninCallbackResult{}
	if w := serveFormPost(t, config, formPostRequest(t, formPostSuccess(), nil)); w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 {
		t.Fatal("a signin result without a session was delivered", w.Code)
	}
}

// oauthFailure obtains a real classified oauth error of one kind from a
// public oauth entry point, since the error type has no constructor.
func oauthFailure(t *testing.T, kind oauth.ErrorKind) error {
	t.Helper()
	var err error
	switch kind {
	case oauth.InvalidInput:
		_, err = oauth.NewValidatedCallbackURL("not a url", nil)
	case oauth.InvalidProof:
		key, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		p, pErr := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: "configured", Version: 1, Issuer: "https://issuer.example", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", RedirectURI: "https://app.example/v1/oauth/callback", ClientID: "client", ClientAuthentication: oauth.PublicClient, Scopes: []string{"openid"}, Algorithms: []string{"ES256"}, KeySet: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, Timeout: time.Second})
		if pErr != nil {
			t.Fatal(pErr)
		}
		defer p.Close()
		_, err = p.VerifySignedAssertion(t.Context(), oauth.SignedAssertion{IDToken: []byte("e30.e30.AAAA")}, oauth.SignedAssertionNonce{OriginalNonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32))})
	case oauth.Refused, oauth.Unavailable, oauth.Unknown, oauth.RefreshGrantRejected:
		t.Fatal("no offline source for kind", kind)
	}
	var classified *oauth.Error
	if !errors.As(err, &classified) || classified.Kind() != kind {
		t.Fatal("could not obtain an oauth error of kind", kind, err)
	}
	return err
}
