package oauthhttp_test

import (
	"errors"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
)

// A selected route whose own handler refuses its configuration refuses the
// whole feature; the same composition with a complete route is admitted.
func TestW3bFeatureRefusesAnIncompleteSelectedRoute(t *testing.T) {
	for name, compose := range map[string]func(t *testing.T, broken bool) oauthhttp.FeatureConfig{
		"signin-start": func(t *testing.T, broken bool) oauthhttp.FeatureConfig {
			start, _, _, _, _ := signinStartFixture(t)
			if broken {
				start.Rate = nil
			}
			return oauthhttp.FeatureConfig{SigninStart: &start}
		},
		"signin-token": func(t *testing.T, broken bool) oauthhttp.FeatureConfig {
			c, _, _, _, _, start := signinTokenRateFixture(t)
			token := c.SigninTokenConfig
			if broken {
				token.Rate = nil
			}
			return oauthhttp.FeatureConfig{SigninStart: &start, SigninToken: &token}
		},
		"form-post callback": func(t *testing.T, broken bool) oauthhttp.FeatureConfig {
			config, _ := formPostFeatureFixture(t)
			if broken {
				config.FormPostCallback.Audience = ""
			}
			return config
		},
		"popup-complete": func(t *testing.T, broken bool) oauthhttp.FeatureConfig {
			complete, callback, owner, _ := popupCompleteFixture(t)
			start, _, _, _, _ := signinStartFixture(t)
			start.Rate = complete.Rate
			start.PopupMode = true
			callback.Signin.Popup = owner
			if broken {
				complete.Rate = nil
			}
			return oauthhttp.FeatureConfig{SigninStart: &start, Callback: &callback, PopupComplete: &complete}
		},
		"link-token": func(t *testing.T, broken bool) oauthhttp.FeatureConfig {
			c, link, _, _, _ := linkTokenFixture(t)
			if broken {
				c.Source = nil
			}
			return oauthhttp.FeatureConfig{LinkStart: &link, LinkToken: &c}
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := oauthhttp.NewFeature(compose(t, false)); err != nil {
				t.Fatal("the complete composition was refused", err)
			}
			if _, err := oauthhttp.NewFeature(compose(t, true)); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("an incomplete route was mounted", err)
			}
		})
	}
}

// A form_post signin callback must share the signin start's provider,
// origin and callback allowlist, each clause alone refusing.
func TestW3bFormPostSigninCompositionIsPaired(t *testing.T) {
	for name, edit := range map[string]func(*oauthhttp.FormPostCallbackConfig){
		"provider":  func(f *oauthhttp.FormPostCallbackConfig) { f.Provider.Version++ },
		"origin":    func(f *oauthhttp.FormPostCallbackConfig) { f.Origin = "https://other.example" },
		"allowlist": func(f *oauthhttp.FormPostCallbackConfig) { f.CallbackAllowlist = f.CallbackAllowlist[:1] },
	} {
		t.Run(name, func(t *testing.T) {
			config, _ := formPostFeatureFixture(t)
			edit(config.FormPostCallback)
			if _, err := oauthhttp.NewFeature(config); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("an unpaired form_post signin composition was admitted", err)
			}
		})
	}
}
