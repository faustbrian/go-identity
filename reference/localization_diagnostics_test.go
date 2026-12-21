package reference

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
)

func TestReferenceLocalizationDiagnosticsReportsSelectedRetainedConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name          string
		locales       []string
		defaultLocale string
		wantLocales   []i18n.Locale
		wantDefault   string
	}{
		{"default is not first catalog", []string{"fi", "en", "de"}, "en", []i18n.Locale{"fi", "en", "de"}, "en"},
		{"non-English default", []string{"de", "en"}, "de", []i18n.Locale{"de", "en"}, "de"},
		{"single locale", []string{"fi"}, "fi", []i18n.Locale{"fi"}, "fi"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, dependencies, features := serverFixture(t)
			features.state.features.localePreferences = localizationMetadataOwner(t, tc.locales, tc.defaultLocale)
			server, err := NewServer(config, dependencies, features)
			if err != nil {
				t.Fatal(err)
			}
			selection, err := NewDiagnosticsContext(DiagnosticLocalizationConfiguration)
			if err != nil {
				t.Fatal(err)
			}
			request := ReferenceDiagnosticsRequest{Context: selection}
			result, err := server.ReferenceDiagnostics(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			metadata, present := result.Summary.LocalizationConfiguration()
			if !present || metadata.DefaultLocale != tc.wantDefault || !slices.Equal(metadata.Locales, tc.wantLocales) {
				t.Fatalf("metadata = %+v, present = %t; want default %q and locales %v", metadata, present, tc.wantDefault, tc.wantLocales)
			}
			if _, present := result.Summary.Deployment(); present {
				t.Fatal("localization selection included unselected deployment")
			}
			if _, present := result.Summary.Lifecycle(); present {
				t.Fatal("localization selection included unselected lifecycle")
			}

			copiedSummary := result.Summary
			metadata.DefaultLocale = "sv"
			metadata.Locales[0] = "sv"
			for _, summary := range []DiagnosticsSummary{result.Summary, copiedSummary} {
				next, present := summary.LocalizationConfiguration()
				if !present || next.DefaultLocale != tc.wantDefault || !slices.Equal(next.Locales, tc.wantLocales) {
					t.Fatal("caller changed an existing summary or its copy")
				}
				next.Locales[0] = "sv"
			}
			nextResult, err := server.ReferenceDiagnostics(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			next, present := nextResult.Summary.LocalizationConfiguration()
			if !present || next.DefaultLocale != tc.wantDefault || !slices.Equal(next.Locales, tc.wantLocales) {
				t.Fatal("caller changed the retained owner or a later diagnostics result")
			}
			owner, present := features.LocalizationConfigurationMetadata()
			if !present || owner.DefaultLocale != tc.wantDefault || !slices.Equal(owner.Locales, tc.wantLocales) {
				t.Fatal("diagnostics mutation changed feature-owned metadata")
			}
			owner.Locales[0] = "sv"
			if retained, _ := result.Summary.LocalizationConfiguration(); !slices.Equal(retained.Locales, tc.wantLocales) {
				t.Fatal("feature result mutation changed the diagnostics snapshot")
			}
		})
	}
}

func TestReferenceLocalizationDiagnosticsPreservesAbsence(t *testing.T) {
	selection, err := NewDiagnosticsContext(DiagnosticLocalizationConfiguration)
	if err != nil {
		t.Fatal(err)
	}
	owner := localizationMetadataOwner(t, []string{"fi"}, "fi")
	for _, tc := range []struct {
		name     string
		features *featureState
	}{
		{"no features", nil},
		{"uncomposed owner", &featureState{localePreferences: owner}},
		{"unselected owner", &featureState{composed: true}},
		{"incomplete owner", &featureState{composed: true, localePreferences: &localePreferenceState{defaultLocale: "fi"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := &Server{state: &storeState{features: tc.features}}
			result, err := server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
			if err != nil {
				t.Fatal(err)
			}
			metadata, present := result.Summary.LocalizationConfiguration()
			if present || metadata.DefaultLocale != "" || metadata.Locales != nil {
				t.Fatal("unavailable localization configuration invented a default or locale list")
			}
		})
	}
	server := &Server{state: &storeState{features: &featureState{composed: true, localePreferences: owner}}}
	unselected, err := NewDiagnosticsContext(DiagnosticDeployment)
	if err != nil {
		t.Fatal(err)
	}
	result, err := server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: unselected})
	if err != nil {
		t.Fatal(err)
	}
	for _, summary := range []DiagnosticsSummary{{}, result.Summary} {
		metadata, present := summary.LocalizationConfiguration()
		if present || metadata.DefaultLocale != "" || metadata.Locales != nil {
			t.Fatal("zero or unselected summary exposed localization configuration")
		}
	}
}

func TestReferenceLocalizationDiagnosticsPreservesSelectorSemantics(t *testing.T) {
	all := []DiagnosticsSelector{
		DiagnosticDeployment, DiagnosticStartupLifecycle, DiagnosticMigration,
		DiagnosticPostgreSQL, DiagnosticDeliveryWorkers, DiagnosticHTTPTransportLimits,
		DiagnosticOrganizationLimits, DiagnosticHTTPPreAuthSessionLifetime,
		DiagnosticHTTPEnterpriseSAMLSessionLifetime, DiagnosticSCIMProtocolLimits,
		DiagnosticDomainProofPolicy, DiagnosticLocalizationConfiguration,
	}
	selected, err := NewDiagnosticsContext(all...)
	if err != nil {
		t.Fatal("full known selection rejected", err)
	}
	slices.Reverse(all)
	reversed, err := NewDiagnosticsContext(all...)
	if err != nil || reversed != selected {
		t.Fatal("selection depends on input order")
	}
	for _, selectors := range [][]DiagnosticsSelector{
		nil, {0}, {255}, {DiagnosticLocalizationConfiguration, DiagnosticLocalizationConfiguration},
		{DiagnosticDeployment, DiagnosticLocalizationConfiguration, DiagnosticDeployment},
		append(slices.Clone(all), DiagnosticLocalizationConfiguration),
	} {
		selection, err := NewDiagnosticsContext(selectors...)
		if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || selection != (DiagnosticsContext{}) {
			t.Fatalf("invalid selectors %v returned a selection or wrong error", selectors)
		}
	}
}

func TestReferenceLocalizationDiagnosticsSurvivesClosureAndCancellation(t *testing.T) {
	config, dependencies, features := serverFixture(t)
	config.Profile = PostgresOnly
	features.state.durable = true
	features.state.features.localePreferences = localizationMetadataOwner(t, []string{"fi", "en"}, "en")
	server, err := NewServer(config, dependencies, features)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := NewDiagnosticsContext(DiagnosticLocalizationConfiguration, DiagnosticStartupLifecycle, DiagnosticDeployment)
	if err != nil {
		t.Fatal(err)
	}
	request := ReferenceDiagnosticsRequest{Context: selection}
	for _, state := range []DiagnosticsStartupState{DiagnosticsStarting, DiagnosticsInitialized, DiagnosticsStopped} {
		if state == DiagnosticsStopped {
			if err := (StoreSet{state: features.state}).Close(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		features.state.mu.Lock()
		features.state.features.ready = state != DiagnosticsStarting
		features.state.mu.Unlock()
		result, err := server.ReferenceDiagnostics(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		metadata, present := result.Summary.LocalizationConfiguration()
		if !present || metadata.DefaultLocale != "en" || !slices.Equal(metadata.Locales, []i18n.Locale{"fi", "en"}) {
			t.Fatalf("lifecycle %q lost retained localization configuration", state)
		}
		if lifecycle, present := result.Summary.Lifecycle(); !present || lifecycle != state {
			t.Fatalf("lifecycle = %q, present = %t; want %q", lifecycle, present, state)
		}
		if deployment, present := result.Summary.Deployment(); !present || deployment.Profile != PostgresOnly || deployment.HandlerTimeout != time.Second {
			t.Fatal("combined localization selection changed deployment metadata")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, cancelDeadline := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancelDeadline()
	for _, tc := range []struct {
		ctx context.Context
		err error
	}{{canceled, context.Canceled}, {expired, context.DeadlineExceeded}, {&localizationDiagnosticsCanceledAfterRead{Context: t.Context()}, context.Canceled}} {
		result, err := server.ReferenceDiagnostics(tc.ctx, request)
		if !errors.Is(err, tc.err) || result != (ReferenceDiagnosticsResult{}) {
			t.Fatal("cancellation returned a partial summary or wrong error")
		}
	}
}

type localizationDiagnosticsCanceledAfterRead struct {
	context.Context
	checked bool
}

func (ctx *localizationDiagnosticsCanceledAfterRead) Err() error {
	if ctx.checked {
		return context.Canceled
	}
	ctx.checked = true
	return nil
}
