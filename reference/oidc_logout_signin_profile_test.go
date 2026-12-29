package reference

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// Username and phone sign-in deliver the OIDC logout synchronizer through a
// readable cookie, a profile no CAPTCHA-gated sign-in combines with.
func TestOIDCLogoutRefusesCaptchaSigninProfiles(t *testing.T) {
	logout := &session.CSRFCookiePolicy{}
	var invalid identity.InvalidInputError
	if _, err := usernameSigninFeature(true, logout); !errors.As(err, &invalid) || invalid.Field != "reference_oauth_confidential_oidc_logout_username_profile" {
		t.Fatal("username CAPTCHA sign-in composed with OIDC logout", err)
	}
	if _, err := phoneSigninFeature(true, logout); !errors.As(err, &invalid) || invalid.Field != "reference_oauth_confidential_oidc_logout_phone_profile" {
		t.Fatal("phone CAPTCHA sign-in composed with OIDC logout", err)
	}
	for _, tc := range []struct {
		captcha bool
		logout  *session.CSRFCookiePolicy
	}{{false, logout}, {true, nil}, {false, nil}} {
		if selected, err := usernameSigninFeature(tc.captcha, tc.logout); err != nil || selected == nil {
			t.Fatal("username sign-in profile refused", tc.captcha, tc.logout != nil, err)
		}
		if selected, err := phoneSigninFeature(tc.captcha, tc.logout); err != nil || selected == nil {
			t.Fatal("phone sign-in profile refused", tc.captcha, tc.logout != nil, err)
		}
	}
}
