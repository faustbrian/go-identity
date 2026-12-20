//go:build integration

package reference_test

import (
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresUnifiedSessionRefreshHTTPS(t *testing.T) {
	for _, method := range []string{"password-totp", "email-otp"} {
		t.Run(method, func(t *testing.T) {
			composed := false
			selection := signupGraphExtensions{
				postgresBaseline: true, passwordMFA: true,
				emailOTPSessionRefresh: true, passwordTOTPSessionRefresh: true,
				passwordTOTPRefreshCheck: true,
				sessionRefreshComposer: func(c reference.StoreConfiguration, d reference.ReferenceDependencies) (reference.StoreSet, error) {
					composed = true
					return reference.ComposeStoresWithUnifiedSessionRefresh(c, d)
				},
			}
			if method == "password-totp" {
				selection.mfaEnrollment = true
			} else {
				selection.emailSignin = "persistent"
			}
			proveReferenceSignupGraphExtensions(t, false, selection, true)
			if !composed {
				t.Fatal("the genuine consumer bypassed the selected unified refresh composer")
			}
		})
	}
}
