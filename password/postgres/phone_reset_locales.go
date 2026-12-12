package passwordpostgres

import (
	"bytes"
	"encoding/json"
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
)

// Both SMS artifacts must use one frozen ordered default and allowlist. The
// OTP owner exposes its authenticated locale field, not mutable configuration.
func validatePhoneResetDeliveryLocalePolicy(c PhonePasswordResetRequestConfig) error {
	if err := validateSignupDeliveryLocalePolicy(c.Delivery); err != nil {
		return err
	}
	field, err := c.SMS.DeliveryLocaleField(nil)
	if err != nil {
		return password.ErrPasswordWork
	}
	if !c.Delivery.RequestLocales {
		if field.Name != "" {
			return password.ErrPasswordWork
		}
		return nil
	}
	locales, err := json.Marshal(c.Delivery.Locales)
	if err != nil || field.Name == "" || field.Value.Kind != identity.FeatureBytes || !bytes.Equal(field.Value.Bytes, locales) {
		return password.ErrPasswordWork
	}
	return nil
}

func (s *phoneResetRequestService) effectiveDeliveryLocales(locales []string) ([]string, error) {
	if err := validateSignupDeliveryLocales(locales, s.c.Delivery); err != nil {
		return nil, err
	}
	if len(locales) == 0 {
		locales = s.c.Delivery.Locales
	}
	return slices.Clone(locales), nil
}
