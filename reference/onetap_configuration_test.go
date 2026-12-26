package reference

import (
	"bytes"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestOneTapSelectionDoesNotDisappearInAnUnrelatedGraph(t *testing.T) {
	selected := func(alter func(*StoreConfiguration)) StoreConfiguration {
		c := StoreConfiguration{
			OneTap: &OneTapConfiguration{}, OTP: &OTPSendConfiguration{},
			PasswordSignup: &PasswordSignupConfiguration{}, PasswordSignin: &PasswordSigninConfiguration{}, Session: &SessionConfiguration{},
		}
		alter(&c)
		return c
	}
	for _, test := range []struct {
		name   string
		config StoreConfiguration
	}{
		{"HTTP without its native owner", StoreConfiguration{HTTPOneTap: &HTTPOneTapConfiguration{EnableStart: true}}},
		{"recovery only", StoreConfiguration{OneTap: &OneTapConfiguration{}}},
		{"public discovery", selected(func(c *StoreConfiguration) { c.ProviderDiscovery = &ProviderDiscoveryConfiguration{} })},
		{"machine workload", selected(func(c *StoreConfiguration) { c.OAuthWorkload = &OAuthWorkloadConfiguration{} })},
		{"standalone Passkey", selected(func(c *StoreConfiguration) {
			c.Passkey = &PasskeyConfiguration{Standalone: &PasskeyStandaloneConfiguration{}}
		})},
		{"HTTP without original pre-auth", selected(func(c *StoreConfiguration) { c.HTTPOneTap = &HTTPOneTapConfiguration{EnableStart: true} })},
	} {
		t.Run(test.name, func(t *testing.T) {
			var state storeState
			var invalid identity.InvalidInputError
			if err := state.composeFeatureStores(test.config, ReferenceDependencies{}); !errors.As(err, &invalid) || invalid.Field != oneTapReferenceField || state.features != nil {
				t.Fatalf("foreign graph did not reject One Tap selection before composing: %v", err)
			}
		})
	}
}

func TestOneTapLinkKeysMustBeSessionKeys(t *testing.T) {
	key := func(version uint32, b byte) session.CSRFKey {
		t.Helper()
		k, err := session.NewCSRFKey(version, bytes.Repeat([]byte{b}, 32))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	a, b, other := key(1, 11), key(2, 12), key(1, 13)
	if !oneTapLinkKeysRetained([]session.CSRFKey{b}, []session.CSRFKey{a, b}) {
		t.Fatal("a session synchronizer key was refused for the link")
	}
	if oneTapLinkKeysRetained([]session.CSRFKey{other}, []session.CSRFKey{a, b}) {
		t.Fatal("a key outside the session's synchronizer keys was accepted for the link")
	}
}
