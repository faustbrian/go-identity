package reference

import (
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

const usernameSignupCaptchaAction risk.Action = "identity.username.signup"

// ComposeStoresWithUsernameSignupCaptcha explicitly selects verification-only
// username registration with native one-use CAPTCHA. Select Username.Signup
// and the original PasswordSignup.PreAuth profile. Leave email signup CAPTCHA
// unselected: this graph installs one CAPTCHA custody history. The ordinary
// email signup is unchanged. HTTPUsername.Signup independently enables the
// existing username route. Apply the selected migrations before serving.
func ComposeStoresWithUsernameSignupCaptcha(c StoreConfiguration, d ReferenceDependencies, captcha PasswordSignupCaptchaConfiguration) (StoreSet, error) {
	u, p := c.Username, c.PasswordSignup
	if u == nil || !u.Signup || u.Policy == nil || u.Policy.ReservedVersion() == 0 || p == nil ||
		p.PreAuth == nil || p.Captcha != nil || p.Native.Captcha != nil || p.Native.Username != nil ||
		p.Native.Delivery.RequestLocales || captcha.Schema == "" {
		return StoreSet{}, invalidUsernameSignupCaptcha()
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{usernameSignupCaptcha: &captcha})
}

func selectUsernameSignupCaptchaRisk(c StoreConfiguration) (StoreConfiguration, error) {
	original := c.Velocity.Native.Policy
	if c.DurableAdmission != nil {
		original = c.DurableAdmission.Policy
	}
	policy, err := original.WithUsernameSignupCaptcha()
	if err != nil {
		return StoreConfiguration{}, invalidUsernameSignupCaptcha()
	}
	if c.DurableAdmission != nil {
		durable := *c.DurableAdmission
		durable.Policy = policy
		c.DurableAdmission = &durable
	} else {
		c.Velocity.Native.Policy = policy
	}
	return carryUsernameRenamePolicy(c, original, policy), nil
}

func invalidUsernameSignupCaptcha() error {
	return identity.InvalidInputError{Field: "reference_username_signup_captcha"}
}
