package passwordpostgres

import (
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// NewEmailChangePreferredLocaleService explicitly selects saved-language
// delivery for the original new-address confirmation link of change-request.
// Primary must select that existing action and c.PreferredLocale is required.
// The original admitted subject/session supplies preference authority; only
// canonical c.Delivery.Locales are eligible, with the first locale as default.
//
// Native composition, intent and encrypted retained rendering remain the same.
// Retries/recovery do not read preferences or change the prepared language.
// The separate old-address notification keeps c.ChangeNotification.Locales.
// Construction performs no IO/callbacks; callback semantics must be versioned
// in ConfigurationID, and borrowed owners must outlive concurrent calls.
func NewEmailChangePreferredLocaleService(primary *EmailPrimarySource, c EmailManagementConfig, keys *keyring.Provider) (*EmailManagementService, error) {
	if primary == nil || primary.config.Action != "identity.email.change-request" || c.PreferredLocale == nil {
		return nil, password.ErrPasswordWork
	}
	if err := validateEmailManagementDeliveryLocales(c, primary.config.Action); err != nil {
		return nil, err
	}
	return newEmailManagementService(primary, c, keys)
}
