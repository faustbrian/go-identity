package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Password compromise is composed only beside password sign-in and the
// canonical link reset: an email-code reset never restores a compromised
// password, so without the link reset compromised users would have no way back.
func TestPasswordCompromiseRequiresTheLinkReset(t *testing.T) {
	var invalid identity.InvalidInputError
	selected := StoreConfiguration{PasswordCompromise: &PasswordCompromiseConfiguration{PolicyID: "incident-response"}, PasswordSignin: &PasswordSigninConfiguration{}, PasswordReset: &PasswordResetConfiguration{}}
	if err := validatePasswordCompromiseSelection(selected); err != nil {
		t.Fatal("a graph with sign-in and the link reset was refused", err)
	}
	for name, change := range map[string]func(*StoreConfiguration){
		"no link reset, email-code only": func(c *StoreConfiguration) {
			c.PasswordReset, c.EmailOTPReset = nil, &EmailOTPResetConfiguration{}
		},
		"no password sign-in": func(c *StoreConfiguration) { c.PasswordSignin = nil },
		"no policy":           func(c *StoreConfiguration) { c.PasswordCompromise = &PasswordCompromiseConfiguration{} },
	} {
		c := selected
		change(&c)
		if err := validatePasswordCompromiseSelection(c); !errors.As(err, &invalid) {
			t.Fatal("an incomplete password compromise graph was composed", name, err)
		}
	}
	if err := validatePasswordCompromiseSelection(StoreConfiguration{}); err != nil {
		t.Fatal("an unselected password compromise was refused", err)
	}
}
