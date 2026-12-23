package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
)

// The direct operation exists only for a composed graph with localization
// selected, and is denied once the graph closes.
func TestLocalizationRequiresComposedSelection(t *testing.T) {
	selected := localizationMetadataOwner(t, []string{"en"}, "en")
	for name, f := range map[string]FeatureSet{
		"zero":       {},
		"unselected": {state: &storeState{features: &featureState{composed: true}}},
		"uncomposed": {state: &storeState{features: &featureState{localePreferences: selected}}},
		"closed":     {state: &storeState{closed: true, features: &featureState{composed: true, localePreferences: selected}}},
	} {
		if service, err := f.Localization(); service != nil || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("localization exposed without a composed selection", name, err)
		}
	}
	if service, err := (FeatureSet{state: &storeState{features: &featureState{composed: true, localePreferences: selected}}}).Localization(); service == nil || err != nil {
		t.Fatal("selected localization unavailable", err)
	}
}

// A handle obtained before Close is denied after it.
func TestLocalizationHandleDeniedAfterClose(t *testing.T) {
	state := &storeState{features: &featureState{composed: true, localePreferences: localizationMetadataOwner(t, []string{"en"}, "en")}}
	service, err := (FeatureSet{state: state}).Localization()
	if err != nil {
		t.Fatal(err)
	}
	state.closed = true
	if result, err := service.I18nResolve(t.Context(), i18n.I18nResolveRequest{}); !errors.As(err, new(identity.UnavailableError)) || result.Localized.Cause != nil {
		t.Fatal("closed graph resolved through an earlier handle", err)
	}
}
