package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/risk"
)

const usernamePasswordSigninCaptchaAction risk.Action = "identity.username.signin"

// ComposeStoresWithUsernameSigninCaptcha selects native one-use CAPTCHA for
// the username/password cookie workflow. Select Username.Signin and its
// original pre-authentication profile. HTTPUsername.Signin independently
// selects the existing route. This profile does not select MFA continuation,
// change ordinary email/phone signin, or expose an HTTP endpoint by itself.
// Apply the selected migration catalog before serving requests.
func ComposeStoresWithUsernameSigninCaptcha(c StoreConfiguration, d ReferenceDependencies, captcha PasswordSigninCaptchaConfiguration) (StoreSet, error) {
	if err := validateUsernameSigninCaptchaSelection(c); err != nil {
		return StoreSet{}, err
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{usernameSigninCaptcha: &captcha})
}

func validateUsernameSigninCaptchaSelection(c StoreConfiguration) error {
	selected, signin := c.Username, c.PasswordSignin
	if selected == nil || !selected.Signin || selected.Policy == nil ||
		signin == nil || signin.PreAuth == nil || c.Session == nil {
		return invalidUsernameSigninCaptcha()
	}
	native := signin.Native
	if native.Transport != password.CookieSignin || native.Username != nil || native.Phone != nil {
		return invalidUsernameSigninCaptcha()
	}
	return nil
}

func selectUsernameSigninCaptchaRisk(c StoreConfiguration) (StoreConfiguration, error) {
	if err := validateUsernameSigninCaptchaSelection(c); err != nil {
		return StoreConfiguration{}, err
	}
	original := c.Velocity.Native.Policy
	if c.DurableAdmission != nil {
		original = c.DurableAdmission.Policy
	}
	policy, err := original.WithUsernamePasswordSigninCaptcha()
	if err != nil {
		return StoreConfiguration{}, invalidUsernameSigninCaptcha()
	}
	if c.DurableAdmission != nil {
		copy := *c.DurableAdmission
		copy.Policy = policy
		c.DurableAdmission = &copy
	} else {
		c.Velocity.Native.Policy = policy
	}
	return rebindPasswordMFACounters(carryUsernameRenamePolicy(c, original, policy), original, policy), nil
}

func carryUsernameRenamePolicy(c StoreConfiguration, original, selected risk.Policy) StoreConfiguration {
	// Rename keeps the exact graph policy. Carry only the already-shared
	// policy through this immutable selection; a foreign policy still fails
	// the ordinary rename guard.
	if rename := c.Username.Rename; rename != nil {
		if counters := rename.Native.Counters.CommandCounters; counters != nil && counters.Policy == original && selected != original {
			usernameCopy, renameCopy, countersCopy := *c.Username, *rename, *counters
			countersCopy.Policy = selected
			renameCopy.Native.Counters.CommandCounters = &countersCopy
			usernameCopy.Rename = &renameCopy
			c.Username = &usernameCopy
		}
	}
	return c
}

func (c PasswordSigninCaptchaConfiguration) composeUsername(policy risk.Policy, signup *PasswordSignupCaptchaConfiguration) (passwordpg.SigninCaptchaConfig, error) {
	selected, err := policy.WithUsernamePasswordSigninCaptcha()
	if err != nil || selected != policy {
		return passwordpg.SigninCaptchaConfig{}, invalidUsernameSigninCaptcha()
	}
	config, err := c.composeForAction(policy, signup, usernamePasswordSigninCaptchaAction)
	if err != nil {
		return passwordpg.SigninCaptchaConfig{}, invalidUsernameSigninCaptcha()
	}
	return config, nil
}

type composedUsernameSigninCaptcha struct{ composedIdentifierSignin }

func (f composedUsernameSigninCaptcha) SigninWithCaptcha(ctx context.Context, r password.SigninRequest, token []byte) (password.SigninResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return password.SigninResult{}, err
	}
	defer done()
	return f.owner.SigninWithCaptcha(w, r, token)
}

func invalidUsernameSigninCaptcha() error {
	return identity.InvalidInputError{Field: "reference_username_signin_captcha"}
}
