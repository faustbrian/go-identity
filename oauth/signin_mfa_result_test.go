package oauth_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
)

func TestSigninMFAChallengeShapeAndRedaction(t *testing.T) {
	callback, err := oauth.NewValidatedCallbackURL("https://app.example/signed-in", []string{"https://app.example/signed-in"})
	if err != nil {
		t.Fatal(err)
	}
	base := oauth.SigninMFAChallenge{SigninCommandID: "AQEBAQEBAQEBAQEBAQEBAQ", ContinuationID: "AgICAgICAgICAgICAgICAg", Methods: []string{"totp", "security-key"}, ExpiresAt: time.Unix(1800000000, 0), Callback: callback}
	fresh, err := oauth.NewSigninMFAChallenge(base, true)
	if err != nil {
		t.Fatal("fresh challenge refused", err)
	}
	if fmt.Sprint(fresh) != "oauth.SigninMFAChallenge(redacted)" {
		t.Fatal("challenge formatted its bearer")
	}
	if _, err := json.Marshal(fresh); err == nil {
		t.Fatal("challenge serialized implicitly")
	}
	replayed := base
	replayed.Replayed = true
	if _, err := oauth.NewSigninMFAChallenge(replayed, false); err != nil {
		t.Fatal("replayed challenge without proof refused", err)
	}
	for name, change := range map[string]func(*oauth.SigninMFAChallenge){
		"no methods":         func(c *oauth.SigninMFAChallenge) { c.Methods = nil },
		"unsupported method": func(c *oauth.SigninMFAChallenge) { c.Methods = []string{"sms"} },
		"duplicate method":   func(c *oauth.SigninMFAChallenge) { c.Methods = []string{"totp", "totp"} },
		"continuation is signin": func(c *oauth.SigninMFAChallenge) {
			c.ContinuationID = c.SigninCommandID
		},
		"malformed signin": func(c *oauth.SigninMFAChallenge) { c.SigninCommandID = "signin" },
		"no expiry":        func(c *oauth.SigninMFAChallenge) { c.ExpiresAt = time.Time{} },
		"no callback":      func(c *oauth.SigninMFAChallenge) { c.Callback = oauth.ValidatedCallbackURL{} },
		"replay with proof": func(c *oauth.SigninMFAChallenge) {
			c.Replayed = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			change(&c)
			if _, err := oauth.NewSigninMFAChallenge(c, true); err == nil {
				t.Fatal("invalid challenge accepted")
			}
		})
	}
	if _, err := oauth.NewSigninMFAChallenge(base, false); err == nil {
		t.Fatal("fresh challenge without proof accepted")
	}
}
