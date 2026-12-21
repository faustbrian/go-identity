package reference

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/faustbrian/go-identity/i18n"
)

func localizationMetadataOwner(t *testing.T, locales []string, defaultLocale string) *localePreferenceState {
	t.Helper()
	registry := i18n.NewErrorRegistry()
	if err := registry.Register("identity.test.denied", "denied", i18n.ParameterSchema{}); err != nil {
		t.Fatal(err)
	}
	input := make([]i18n.Catalog, len(locales))
	for i, locale := range locales {
		input[i] = i18n.Catalog{Locale: locale, Version: 1,
			Messages: []i18n.Message{{ID: "denied", Template: "Ordinary synthetic text"}},
		}
	}
	catalogs, err := i18n.NewCatalogStore(input)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := i18n.NewConfiguredResolver(i18n.ResolverConfig{
		Registry: registry, Catalogs: catalogs, Fallbacks: []i18n.Locale{i18n.Locale(defaultLocale)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &localePreferenceState{resolver: resolver, catalogs: catalogs, defaultLocale: defaultLocale}
}

func TestLocalizationConfigurationMetadataReadsRetainedLocalesAndDefault(t *testing.T) {
	for _, tc := range []struct {
		name          string
		locales       []string
		defaultLocale string
		wantLocales   []i18n.Locale
		wantDefault   string
	}{
		{"default is not first catalog", []string{"fi", "en", "de"}, "en", []i18n.Locale{"fi", "en", "de"}, "en"},
		{"non-reference default", []string{"de", "en"}, "de", []i18n.Locale{"de", "en"}, "de"},
		{"one selected locale", []string{"fi"}, "fi", []i18n.Locale{"fi"}, "fi"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := &storeState{features: &featureState{
				composed: true, localePreferences: localizationMetadataOwner(t, tc.locales, tc.defaultLocale),
			}}
			features := FeatureSet{state: state}
			metadata, present := features.LocalizationConfigurationMetadata()
			if !present || metadata.DefaultLocale != tc.wantDefault || !slices.Equal(metadata.Locales, tc.wantLocales) {
				t.Fatalf("metadata = %+v, present = %t; want default %q and locales %v", metadata, present, tc.wantDefault, tc.wantLocales)
			}
			payload, err := json.Marshal(metadata)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(payload, &fields); err != nil || len(fields) != 2 || fields["DefaultLocale"] == nil || fields["Locales"] == nil {
				t.Fatal("metadata serialization must contain only the selected locale list and default")
			}
			changed, present := features.LocalizationConfigurationMetadata()
			if !present {
				t.Fatal("selected owner disappeared")
			}
			changed.DefaultLocale = "sv"
			changed.Locales[0] = "sv"
			if metadata.DefaultLocale != tc.wantDefault || !slices.Equal(metadata.Locales, tc.wantLocales) {
				t.Fatal("a later caller-owned result changed an earlier observation")
			}
			if next, present := features.LocalizationConfigurationMetadata(); !present || next.DefaultLocale != tc.wantDefault || !slices.Equal(next.Locales, tc.wantLocales) {
				t.Fatal("caller changed retained localization metadata")
			}
			state.mu.Lock()
			state.closed = true
			state.mu.Unlock()
			if closed, present := features.LocalizationConfigurationMetadata(); !present || closed.DefaultLocale != tc.wantDefault || !slices.Equal(closed.Locales, tc.wantLocales) {
				t.Fatal("closed graph lost retained localization metadata")
			}
		})
	}
}

func TestLocalizationConfigurationMetadataAbsentWithoutComposedOwner(t *testing.T) {
	owner := localizationMetadataOwner(t, []string{"fi"}, "fi")
	for _, tc := range []struct {
		name     string
		features FeatureSet
	}{
		{"zero handle", FeatureSet{}},
		{"no features", FeatureSet{state: &storeState{}}},
		{"uncomposed owner", FeatureSet{state: &storeState{features: &featureState{localePreferences: owner}}}},
		{"unselected locale owner", FeatureSet{state: &storeState{features: &featureState{composed: true}}}},
		{"incomplete owner", FeatureSet{state: &storeState{features: &featureState{composed: true, localePreferences: &localePreferenceState{defaultLocale: "fi"}}}}},
		{"missing retained default", FeatureSet{state: &storeState{features: &featureState{composed: true, localePreferences: &localePreferenceState{resolver: owner.resolver, catalogs: owner.catalogs}}}}},
		{"missing retained catalogs", FeatureSet{state: &storeState{features: &featureState{composed: true, localePreferences: &localePreferenceState{resolver: owner.resolver, defaultLocale: "fi"}}}}},
		{"empty catalog snapshot", FeatureSet{state: &storeState{features: &featureState{composed: true, localePreferences: &localePreferenceState{resolver: owner.resolver, catalogs: &i18n.CatalogStore{}, defaultLocale: "fi"}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metadata, present := tc.features.LocalizationConfigurationMetadata()
			if present || metadata.DefaultLocale != "" || metadata.Locales != nil {
				t.Fatal("absent or incomplete composition fabricated localization metadata")
			}
		})
	}
}
