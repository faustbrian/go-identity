package passwordpostgres

import (
	"crypto/sha256"
	"encoding/json"
	"slices"

	"github.com/faustbrian/go-identity/i18n"
	password "github.com/faustbrian/go-identity/password"
)

// Request-selected signup delivery is deliberately not preference persistence
// or negotiation. Only the transport owner matches sources; native custody
// admits its bounded effective chain against frozen canonical startup policy.
func validateSignupDeliveryLocalePolicy(c SignupDeliveryConfig) error {
	if !c.RequestLocales {
		return nil
	}
	if len(c.Locales) == 0 || len(c.Locales) > 8 {
		return password.ErrPasswordWork
	}
	return validateSignupStoredDeliveryLocales(c.Locales)
}

func validateSignupStoredDeliveryLocales(locales []string) error {
	if len(locales) > 8 {
		return password.ErrPasswordWork
	}
	for i, locale := range locales {
		// Delivery's message contract is narrower than the general i18n tag
		// contract. Reject it here rather than after password work/issuance.
		if len(locale) == 0 || len(locale) > 35 || slices.Contains(locales[:i], locale) {
			return password.ErrPasswordWork
		}
		canonical, err := i18n.CanonicalLocale(locale)
		if err != nil || string(canonical) != locale {
			return password.ErrPasswordWork
		}
	}
	return nil
}

func validateSignupDeliveryLocales(locales []string, c SignupDeliveryConfig) error {
	if len(locales) == 0 {
		return nil
	}
	if !c.RequestLocales || len(locales) > 8 {
		return password.ErrPasswordWork
	}
	for i, locale := range locales {
		if len(locale) == 0 || len(locale) > 35 || !slices.Contains(c.Locales, locale) || slices.Contains(locales[:i], locale) {
			return password.ErrPasswordWork
		}
	}
	return nil
}

func signupDeliveryLocaleProfile(profile [32]byte, c SignupDeliveryConfig) ([32]byte, error) {
	if !c.RequestLocales {
		return profile, nil
	}
	frame, err := json.Marshal(struct {
		Profile [32]byte
		Policy  string
	}{profile, "identity-password-signup-request-delivery-locales-v1"})
	if err != nil {
		return [32]byte{}, password.ErrPasswordWork
	}
	defer clear(frame)
	return sha256.Sum256(frame), nil
}

func (s *SignupService) generationForSignup(locales []string) signupGenerationPreparation {
	generation := s.generation()
	if len(locales) != 0 {
		generation.delivery.locales = slices.Clone(locales)
	}
	return generation
}
