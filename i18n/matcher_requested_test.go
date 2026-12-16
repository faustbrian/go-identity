package i18n_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/i18n"
)

func TestMatchRequestedDistinguishesSelectionFromImplicitFallback(t *testing.T) {
	for _, tc := range []struct {
		name      string
		requested []string
		want      i18n.Locale
		legacy    i18n.Locale
	}{
		{"absent", nil, "", "en"},
		{"empty", []string{}, "", "en"},
		{"unsupported", []string{"fr"}, "", "en"},
		{"explicit default", []string{"en"}, "en", "en"},
		{"regional lookup", []string{"fi-FI"}, "fi", "fi"},
		{"singleton truncation", []string{"fi-Latn-FI-x-private"}, "fi", "fi"},
		{"canonical alias", []string{"FIN"}, "fi", "fi"},
		{"configured alias", []string{"custom"}, "fi", "fi"},
		{"unsupported before supported", []string{"fr", "fi"}, "fi", "fi"},
		{"weighted", []string{"fi;q=0.2", "en;q=0.9"}, "en", "en"},
		{"stable tie", []string{"fi;q=0.9", "en;q=0.900"}, "fi", "fi"},
		{"wildcard", []string{"*"}, "en", "en"},
		{"wildcard defers to concrete", []string{"*;q=1", "fi;q=0.8"}, "fi", "fi"},
		{"wildcard excludes default", []string{"*", "en;q=0"}, "fi", "fi"},
		{"exclusion only", []string{"en;q=0"}, "", "fi"},
		{"unsupported and exclusion", []string{"fr", "en;q=0"}, "", "fi"},
		{"specific positive overrides wildcard exclusion", []string{"*;q=0", "fi"}, "fi", "fi"},
		{"zero weight cannot select", []string{"fi;q=0"}, "", "en"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := i18n.MatchInput{
				Requested: tc.requested,
				Supported: []i18n.Locale{"en", "fi"}, Default: "en",
				Aliases: []i18n.LocaleAlias{{Alias: "custom", Locale: "fi"}},
			}
			before := append([]string{}, tc.requested...)
			got, matched, err := (i18n.DefaultMatcher{}).MatchRequested(input)
			if err != nil || got != tc.want || matched != (tc.want != "") {
				t.Fatalf("MatchRequested = %q, %t, %v; want %q, %t, nil", got, matched, err, tc.want, tc.want != "")
			}
			if !reflect.DeepEqual(before, append([]string{}, input.Requested...)) {
				t.Fatal("requested order or contents changed")
			}
			legacy, err := (i18n.DefaultMatcher{}).Match(input)
			if err != nil || legacy != tc.legacy {
				t.Fatalf("Match = %q, %v; want unchanged fallback %q", legacy, err, tc.legacy)
			}
		})
	}
}

func TestMatchRequestedUsesSupportedLocalesAndSpecificExclusions(t *testing.T) {
	for _, tc := range []struct {
		requested []string
		want      i18n.Locale
	}{
		{[]string{"iw"}, "he"},
		{[]string{"en;q=0", "en-GB"}, "en-GB"},
		{[]string{"en;q=0", "en-GB-x-private"}, ""},
		{[]string{"de"}, ""},
	} {
		got, matched, err := (i18n.DefaultMatcher{}).MatchRequested(i18n.MatchInput{
			Requested: tc.requested, Supported: []i18n.Locale{"en-GB", "he"}, Default: "he",
		})
		if err != nil || got != tc.want || matched != (tc.want != "") {
			t.Fatalf("MatchRequested(%v) = %q, %t, %v; want %q", tc.requested, got, matched, err, tc.want)
		}
	}
}

func TestMatchRequestedAcceptLanguageHeader(t *testing.T) {
	for _, tc := range []struct {
		header   string
		want     i18n.Locale
		excluded bool
	}{
		{"", "", false},
		{", ,", "", false},
		{" fr-FR ; q=0.9, en ; q=0.8 ", "en", false},
		{" fr-FR ; q=0.9 ", "", false},
		{" * ; q=0, fi-FI ; q=1 ", "", true},
		{" * ; q=0, fi ; q=1 ", "fi", false},
	} {
		requested, err := i18n.ParseAcceptLanguage(tc.header)
		if err != nil {
			t.Fatal(err)
		}
		got, matched, err := (i18n.DefaultMatcher{}).MatchRequested(i18n.MatchInput{
			Requested: requested, Supported: []i18n.Locale{"en", "fi"}, Default: "en",
		})
		if tc.excluded {
			var excluded i18n.NoAcceptableLocaleError
			if !errors.As(err, &excluded) || got != "" || matched {
				t.Fatalf("excluded lookup target returned %q, %t, %v", got, matched, err)
			}
			continue
		}
		if err != nil || got != tc.want || matched != (tc.want != "") {
			t.Fatalf("parsed header returned %q, %t, %v; want %q", got, matched, err, tc.want)
		}
	}
}

func TestMatchRequestedRetainsValidationAndExclusionFailures(t *testing.T) {
	for _, input := range []i18n.MatchInput{
		{},
		{Supported: []i18n.Locale{"en"}, Default: "fi"},
		{Supported: []i18n.Locale{"en", "en"}, Default: "en"},
		{Requested: make([]string, 33), Supported: []i18n.Locale{"en"}, Default: "en"},
		{Requested: []string{strings.Repeat("a", 65)}, Supported: []i18n.Locale{"en"}, Default: "en"},
		{Requested: []string{"fi;q=.5"}, Supported: []i18n.Locale{"en"}, Default: "en"},
		{Requested: []string{"en", "EN"}, Supported: []i18n.Locale{"en"}, Default: "en"},
		{Requested: []string{"FIN", "fi"}, Supported: []i18n.Locale{"en"}, Default: "en"},
	} {
		got, matched, err := (i18n.DefaultMatcher{}).MatchRequested(input)
		var invalid i18n.InvalidLocaleError
		if !errors.As(err, &invalid) || got != "" || matched {
			t.Fatalf("invalid input returned %q, %t, %v", got, matched, err)
		}
	}
	for _, requested := range [][]string{{"*;q=0"}, {"en;q=0", "fi;q=0"}, {"fr", "*;q=0"}} {
		got, matched, err := (i18n.DefaultMatcher{}).MatchRequested(i18n.MatchInput{
			Requested: requested, Supported: []i18n.Locale{"en", "fi"}, Default: "en",
		})
		var excluded i18n.NoAcceptableLocaleError
		if !errors.As(err, &excluded) || got != "" || matched {
			t.Fatalf("all-excluded input returned %q, %t, %v", got, matched, err)
		}
	}
}
