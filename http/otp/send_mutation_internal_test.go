package otphttp

import (
	"net/http"

	"github.com/faustbrian/go-identity/otp"
)

// NewResetSelectionSendHandlerForMutation builds the password reset send
// selection directly, so rows can pin the selection's consistency refusals,
// which the public constructors never violate.
func NewResetSelectionSendHandlerForMutation(c EmailSigninSendConfig, reset otp.PasswordResetService, phone bool) (http.Handler, error) {
	c.Service = &passwordResetSendSelection{reset}
	var profile *phoneSigninSendProfile
	if phone {
		profile = &phoneSigninSendProfile{}
	}
	return newSigninSendHandlerSelected(c, nil, profile, nil)
}
