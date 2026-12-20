package turnstile_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	httpclient "github.com/faustbrian/go-http-client/v2"
	"github.com/faustbrian/go-identity/risk/captcha"
	"github.com/faustbrian/go-identity/risk/captcha/turnstile"
)

func TestTurnstileRejectsValidForeignProviderProfilesBeforeIO(t *testing.T) {
	for _, profile := range []struct {
		provider, api, version, tier, apiProfile, action string
	}{
		{"recaptcha", "classic_siteverify", "v3", "standard", "classic_siteverify/v3", "signup"},
		{"hcaptcha", "siteverify", "2026-08-11", "publisher_pro", "siteverify/publisher_pro", ""},
		{"captchafox", "siteverify", "2026-08-11", "free", "siteverify/free", ""},
	} {
		t.Run(profile.provider, func(t *testing.T) {
			wall := wallClock{time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)}
			cfg := config()
			cfg.Profile.Provider, cfg.Profile.API = profile.provider, profile.api
			cfg.Profile.Version, cfg.Profile.Tier = profile.version, profile.tier
			cfg.Profile.APIProfile, cfg.Profile.ExpectedAction = profile.apiProfile, profile.action
			cfg.Profile.ExpectedCData = captcha.OptionalString{}
			cfg.Profile.ChallengeMaxAge, cfg.Profile.Clock = 2*time.Minute, wall
			httpOwner, err := httpclient.New(httpclient.Config{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Error("foreign provider configuration performed Cloudflare I/O")
				return nil, errors.New("unexpected provider exchange")
			})})
			if err != nil {
				t.Fatal(err)
			}
			defer httpOwner.Close()
			provider, err := turnstile.New(cfg, httpOwner, wall)
			if provider != nil {
				defer provider.Close(context.Background())
			}
			if !errors.Is(err, captcha.ErrInvalidConfiguration) || provider != nil {
				t.Fatal("Turnstile constructed a client for another provider", err)
			}
		})
	}
}
