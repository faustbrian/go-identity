package i18n

import (
	"errors"
	"testing"
)

// A three-digit UN M.49 region is a region subtag; a three-character subtag
// with a letter in region position is not, so the tag is malformed.
func TestCanonicalLocaleNumericRegion(t *testing.T) {
	if got, err := CanonicalLocale("es-419"); err != nil || got != "es-419" {
		t.Fatal("numeric region refused", got, err)
	}
	for _, raw := range []string{"es-41a", "es-4a9"} {
		if got, err := CanonicalLocale(raw); !errors.As(err, new(InvalidLocaleError)) || got != "" {
			t.Fatal("non-numeric three-character region accepted", raw, got)
		}
	}
}

// Malformed, unsorted, duplicate or dangling aliases fail the whole match.
func TestMatchRefusesInvalidAliases(t *testing.T) {
	base := MatchInput{Requested: []string{"en"}, Supported: []Locale{"en", "fi"}, Default: "en"}
	for name, aliases := range map[string][]LocaleAlias{
		"wildcard":    {{Alias: "*", Locale: "en"}},
		"uppercase":   {{Alias: "EN-x", Locale: "en"}},
		"unsorted":    {{Alias: "zz", Locale: "en"}, {Alias: "aa", Locale: "fi"}},
		"duplicate":   {{Alias: "aa", Locale: "en"}, {Alias: "aa", Locale: "fi"}},
		"unsupported": {{Alias: "aa", Locale: "sv"}},
		"empty":       {{Alias: "aa", Locale: ""}},
		"malformed":   {{Alias: "a a", Locale: "en"}},
	} {
		input := base
		input.Aliases = aliases
		if got, err := (DefaultMatcher{}).Match(input); !errors.As(err, new(InvalidLocaleError)) || got != "" {
			t.Fatal("invalid alias accepted", name, got, err)
		}
	}
}

// Progressive lookup drops a trailing singleton with its last subtag and
// stops at a bare private-use prefix instead of matching it.
func TestMatchTruncatesPrivateUseRanges(t *testing.T) {
	input := MatchInput{Requested: []string{"x-ab"}, Supported: []Locale{"en", "fi"}, Default: "fi"}
	if got, requested, err := (DefaultMatcher{}).MatchRequested(input); err != nil || requested || got != "" {
		t.Fatal("bare private-use range matched", got, requested, err)
	}
	if got, err := (DefaultMatcher{}).Match(input); err != nil || got != "fi" {
		t.Fatal("unmatched private-use range did not fall back to the default", got, err)
	}
}
