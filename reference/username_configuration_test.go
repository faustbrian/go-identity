package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/username"
)

func TestUsernameSignupCaptchaSelectionRequiresOneExactSignupProfile(t *testing.T) {
	policy, err := username.NewPolicy(username.ReferencePolicySpec())
	if err != nil {
		t.Fatal(err)
	}
	selected := StoreConfiguration{
		Username:       &UsernameConfiguration{Policy: policy, Signup: true},
		PasswordSignup: &PasswordSignupConfiguration{PreAuth: &PasswordPreAuthConfiguration{}},
	}
	for _, variant := range []struct {
		name   string
		change func(*StoreConfiguration)
	}{
		{"no username signup", func(c *StoreConfiguration) { c.Username.Signup = false }},
		{"no original flow", func(c *StoreConfiguration) { c.PasswordSignup.PreAuth = nil }},
		{"another signup CAPTCHA store selected", func(c *StoreConfiguration) { c.PasswordSignup.Captcha = &PasswordSignupCaptchaConfiguration{} }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			c, u, p := selected, *selected.Username, *selected.PasswordSignup
			c.Username, c.PasswordSignup = &u, &p
			variant.change(&c)
			_, err := ComposeStoresWithUsernameSignupCaptcha(c, ReferenceDependencies{}, PasswordSignupCaptchaConfiguration{Schema: "username_signup_captcha"})
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || invalid.Field != "reference_username_signup_captcha" {
				t.Fatal("incompatible signup selection did not fail at the startup boundary", err)
			}
		})
	}
}

func TestUsernameCompositionIsExplicitAndRequiresRealOwners(t *testing.T) {
	if selected, err := composeUsernameSelected(StoreConfiguration{}, ReferenceDependencies{}, risk.Evaluator{}, nil, nil, nil); err != nil || selected != nil {
		t.Fatal("unselected username acquired owners", err)
	}
	p, err := username.NewPolicy(username.ReferencePolicySpec())
	if err != nil {
		t.Fatal(err)
	}
	for _, selected := range []*UsernameConfiguration{{}, {Policy: p}, {Policy: p, Signup: true}, {Policy: p, Signin: true}} {
		if state, err := composeUsernameSelected(StoreConfiguration{Username: selected}, ReferenceDependencies{}, risk.Evaluator{}, nil, nil, nil); err == nil || state != nil {
			t.Fatal("username selection accepted absent real upstream owner")
		}
	}
}

func TestUsernameHandlesDenyUnselectedGraph(t *testing.T) {
	f := FeatureSet{}
	if owner, err := f.UsernameSignup(); err == nil || owner != nil {
		t.Fatal("empty graph exposed username signup")
	}
	if owner, err := f.UsernameRegistrationVerification(); err == nil || owner != nil {
		t.Fatal("empty graph exposed username registration confirmation")
	}
	if owner, err := f.UsernameSignin(); err == nil || owner != nil {
		t.Fatal("empty graph exposed username signin")
	}
	if owner, err := f.UsernameAvailability(); err == nil || owner != nil {
		t.Fatal("empty graph exposed username availability")
	}
	if owner, err := f.UsernameRename(); err == nil || owner != nil {
		t.Fatal("empty graph exposed protected rename")
	}
	if owner, err := f.UsernameSignupPreAuth(); err == nil || owner != nil {
		t.Fatal("empty graph exposed username signup initiation")
	}
	if owner, err := f.UsernameSigninPreAuth(); err == nil || owner != nil {
		t.Fatal("empty graph exposed username signin initiation")
	}
}

func TestUsernameHTTPSelectionRequiresActualNativeOwners(t *testing.T) {
	if state, err := composeUsernameHTTP(StoreConfiguration{}, nil, nil, nil, nil); err != nil || state != nil {
		t.Fatal("unselected username acquired HTTP state", err)
	}
	for _, selected := range []*HTTPUsernameConfiguration{{}, {Signup: true}, {Signin: true}, {Availability: true}, {Rename: &HTTPPasswordProtectionConfiguration{}}} {
		if state, err := composeUsernameHTTP(StoreConfiguration{HTTPUsername: selected}, nil, nil, nil, nil); err == nil || state != nil {
			t.Fatal("username HTTP selection accepted absent native owner")
		}
	}
}
