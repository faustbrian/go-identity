package reference

import "github.com/faustbrian/go-identity/i18n"

// LocalizationConfigurationMetadata is detached configuration from the selected
// locale-preference owner, not negotiated languages or message content.
type LocalizationConfigurationMetadata struct {
	// DefaultLocale is the first configured fallback retained at composition.
	// It applies when a resolution request supplies no explicit default.
	DefaultLocale string
	// Locales contains the catalog's canonical tags in construction order,
	// not delivery-template languages. Each read owns its nonempty slice.
	Locales []i18n.Locale
}

// LocalizationConfigurationMetadata reads the selected locale-preference
// owner's retained default and catalog locale snapshot. False means no completed
// composition or no complete locale owner; it never substitutes catalog defaults.
// This read performs no I/O, callbacks, preference reads or rendering. It does
// not require HTTP selection or initialization and remains available after Close.
// Returned values are caller-owned. Concurrent calls return independent locale slices.
func (f FeatureSet) LocalizationConfigurationMetadata() (LocalizationConfigurationMetadata, bool) {
	if f.state == nil {
		return LocalizationConfigurationMetadata{}, false
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	features := f.state.features
	if features == nil || !features.composed || features.localePreferences == nil {
		return LocalizationConfigurationMetadata{}, false
	}
	owner := features.localePreferences
	if owner.resolver == nil || owner.catalogs == nil || owner.defaultLocale == "" {
		return LocalizationConfigurationMetadata{}, false
	}
	locales, _ := owner.catalogs.Locales()
	if len(locales) == 0 {
		return LocalizationConfigurationMetadata{}, false
	}
	return LocalizationConfigurationMetadata{DefaultLocale: owner.defaultLocale, Locales: locales}, true
}
