package oauthhttp_test

import (
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// Popup complete refuses an incomplete or colliding configuration.
func TestPopupCompleteRefusesIncompleteConfiguration(t *testing.T) {
	strictFlow, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteStrictMode})
	for name, edit := range map[string]func(*oauthhttp.PopupCompleteConfig){
		"no popup owner":  func(c *oauthhttp.PopupCompleteConfig) { c.Popup = nil },
		"no rate":         func(c *oauthhttp.PopupCompleteConfig) { c.Rate = nil },
		"no clock":        func(c *oauthhttp.PopupCompleteConfig) { c.Now = nil },
		"no audience":     func(c *oauthhttp.PopupCompleteConfig) { c.Audience = "" },
		"no duration":     func(c *oauthhttp.PopupCompleteConfig) { c.MaximumDuration = 0 },
		"other redirect":  func(c *oauthhttp.PopupCompleteConfig) { c.Provider.RedirectURI = "https://app.example/elsewhere" },
		"no callbacks":    func(c *oauthhttp.PopupCompleteConfig) { c.CallbackAllowlist = nil },
		"unnamed session": func(c *oauthhttp.PopupCompleteConfig) { c.Cookie = session.CookiePolicy{} },
		"strict flow":     func(c *oauthhttp.PopupCompleteConfig) { c.FlowCookie = strictFlow },
		"unnamed device":  func(c *oauthhttp.PopupCompleteConfig) { c.Device.Cookie = session.CookiePolicy{} },
		"unnamed csrf":    func(c *oauthhttp.PopupCompleteConfig) { c.CSRFCookie = session.CSRFCookiePolicy{} },
		"colliding csrf": func(c *oauthhttp.PopupCompleteConfig) {
			c.CSRFCookie, _ = session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
		},
		"device codec": func(c *oauthhttp.PopupCompleteConfig) { c.Device.Keys = nil },
		"no network":   func(c *oauthhttp.PopupCompleteConfig) { c.Network = identityhttp.NetworkConfig{} },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _ := popupCompleteFixture(t)
			edit(&c)
			if _, err := oauthhttp.NewPopupCompleteHandler(c); err == nil {
				t.Fatal("an incomplete popup complete was admitted")
			}
		})
	}
}

// Popup complete maps its native refusals to their documented status
// without credentials.
func TestPopupCompleteMapsNativeRefusals(t *testing.T) {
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
			c, _, owner, r := popupCompleteFixture(t)
			owner.completeErr = tc.err
			if w := servePopupComplete(t, c, r); w.Code != tc.status || len(w.Result().Cookies()) != 0 {
				t.Fatal("the popup refusal was not mapped", w.Code, w.Body.String())
			}
		})
	}
}

// Signin-token refuses an incomplete configuration and maps its native
// refusals.
func TestSigninTokenConfigurationAndRefusals(t *testing.T) {
	for name, edit := range map[string]func(*oauthhttp.SigninTokenConfig){
		"unnamed session": func(c *oauthhttp.SigninTokenConfig) { c.Cookie = session.CookiePolicy{} },
		"unnamed device":  func(c *oauthhttp.SigninTokenConfig) { c.Device.Cookie = session.CookiePolicy{} },
		"unnamed csrf":    func(c *oauthhttp.SigninTokenConfig) { c.CSRFCookie = session.CSRFCookiePolicy{} },
		"device codec":    func(c *oauthhttp.SigninTokenConfig) { c.Device.Keys = nil },
		"no network":      func(c *oauthhttp.SigninTokenConfig) { c.Network = identityhttp.NetworkConfig{} },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _, _ := signinTokenFixture(t)
			edit(&c)
			if _, err := oauthhttp.NewSigninTokenHandler(c); err == nil {
				t.Fatal("an incomplete signin-token was admitted")
			}
		})
	}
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
			c, _, _, owner, r := signinTokenFixture(t)
			owner.err = tc.err
			if w := serveSigninToken(t, c, r); w.Code != tc.status || len(w.Result().Cookies()) != 0 {
				t.Fatal("the signin-token refusal was not mapped", w.Code, w.Body.String())
			}
		})
	}
}

// Link-token refuses an incomplete configuration and maps its native
// refusals.
func TestLinkTokenConfigurationAndRefusals(t *testing.T) {
	for name, edit := range map[string]func(*oauthhttp.LinkTokenConfig){
		"no source":       func(c *oauthhttp.LinkTokenConfig) { c.Source = nil },
		"no completion":   func(c *oauthhttp.LinkTokenConfig) { c.Complete = nil },
		"no rate":         func(c *oauthhttp.LinkTokenConfig) { c.Rate = nil },
		"no clock":        func(c *oauthhttp.LinkTokenConfig) { c.Now = nil },
		"other redirect":  func(c *oauthhttp.LinkTokenConfig) { c.Provider.RedirectURI = "https://app.example/elsewhere" },
		"unnamed session": func(c *oauthhttp.LinkTokenConfig) { c.Cookie = session.CookiePolicy{} },
		"no network":      func(c *oauthhttp.LinkTokenConfig) { c.Network = identityhttp.NetworkConfig{} },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _, _ := linkTokenFixture(t)
			edit(&c)
			if _, err := oauthhttp.NewLinkTokenHandler(c); err == nil {
				t.Fatal("an incomplete link-token was admitted")
			}
		})
	}
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"rate limited": {identityhttp.ErrRateLimited, http.StatusTooManyRequests},
		"refused":      {oauthFailure(t, oauth.InvalidProof), http.StatusForbidden},
		"invalid":      {oauthFailure(t, oauth.InvalidInput), http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, owner, _, r := linkTokenFixture(t)
			owner.err = tc.err
			if w := serveLinkToken(t, c, r); w.Code != tc.status {
				t.Fatal("the link-token refusal was not mapped", w.Code, w.Body.String())
			}
		})
	}
	c, _, owner, _, r := linkTokenFixture(t)
	owner.sourceErr = identity.ForbiddenError{}
	if w := serveLinkToken(t, c, r); w.Code != http.StatusForbidden || owner.calls != 0 {
		t.Fatal("a refused attribution reached the link", w.Code)
	}
}
