package mfahttp

import (
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// Native custody is not authentication: the caller first validates the exact
// fresh password/TOTP session. Only the protected final response may reveal it.
func prepareTrustedDeviceDelivery(c TOTPVerifyConfig, s input, credential mfa.TrustedDeviceCredential) (func() (string, error), error) {
	present := credential != (mfa.TrustedDeviceCredential{})
	if s.request.TrustDevice != present {
		return nil, identityhttp.ErrUnavailable
	}
	if !present {
		return nil, nil
	}
	if !c.TrustedDevice || !c.PasswordPrimary || c.PasskeyPrimary || s.request.CommandID == "" || s.recovery.CommandID != "" || s.otp.CommandID != "" {
		return nil, identityhttp.ErrUnavailable
	}
	token, expiresAt, err := credential.Bindings()
	if err != nil {
		return nil, identityhttp.ErrUnavailable
	}
	now := c.Now()
	if _, err := session.TrustedDeviceCookieAttributes(now, expiresAt); err != nil {
		return nil, identityhttp.ErrUnavailable
	}
	return func() (cookie string, err error) {
		defer func() {
			if recover() != nil {
				cookie, err = "", identityhttp.ErrUnavailable
			}
		}()
		at := c.Now()
		if at.Before(now) {
			return "", identityhttp.ErrUnavailable
		}
		// Max-Age is calculated at wire commitment, not preparation; middleware
		// waits must not extend the Reference profile's original absolute expiry.
		attributes, err := session.TrustedDeviceCookieAttributes(at, expiresAt)
		if err != nil {
			return "", identityhttp.ErrUnavailable
		}
		wire, err := token.Reveal()
		if err != nil || len(wire) != 43 {
			return "", identityhttp.ErrUnavailable
		}
		if _, err := session.ParseToken(wire); err != nil {
			return "", identityhttp.ErrUnavailable
		}
		attributes.Value = wire
		return attributes.String(), nil
	}, nil
}
