package i18n_test

import (
	"testing"

	"github.com/faustbrian/go-identity/i18n"
)

func TestCanonicalLocaleBCP47Example(t *testing.T) {
	// RFC 5646 §3.1.8: the registered Resian variants precede the
	// orthography variant. Case does not change the stored locale identity.
	// https://www.rfc-editor.org/rfc/rfc5646.html#section-3.1.8
	const canonical = "sl-rozaj-biske-1994"
	for _, raw := range []string{canonical, "SL-ROZAJ-BISKE-1994"} {
		got, err := i18n.CanonicalLocale(raw)
		if err != nil || got != canonical {
			t.Errorf("CanonicalLocale(%q) = %q, %v; want %q", raw, got, err, canonical)
		}
	}
}

func TestLocaleLookupRFC4647PrivateUseFallback(t *testing.T) {
	// RFC 4647 §3.4's lookup pattern, including removal of the private-use
	// singleton with the last private-use subtag.
	// https://www.rfc-editor.org/rfc/rfc4647.html#section-3.4
	wantOrder := []i18n.Locale{
		"zh-Hant-CN-x-private1-private2",
		"zh-Hant-CN-x-private1",
		"zh-Hant-CN",
		"zh-Hant",
		"zh",
		"en",
	}
	for i, want := range wantOrder {
		got, err := (i18n.DefaultMatcher{}).Match(i18n.MatchInput{
			Requested: []string{"zh-Hant-CN-x-private1-private2"},
			Supported: wantOrder[i:],
			Default:   "en",
		})
		if err != nil || got != want {
			t.Fatalf("lookup with supported suffix %v = %q, %v; want %q", wantOrder[i:], got, err, want)
		}
	}
}

func TestLocaleLookupRFC9110WeightedHeader(t *testing.T) {
	// RFC 9110 §12.5.4's Accept-Language example.
	// https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.4
	requested, err := i18n.ParseAcceptLanguage("da, en-gb;q=0.8, en;q=0.7")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		supported []i18n.Locale
		want      i18n.Locale
	}{
		{[]i18n.Locale{"en", "en-GB", "da", "fi"}, "da"},
		{[]i18n.Locale{"en", "en-GB", "fi"}, "en-GB"},
		{[]i18n.Locale{"en", "fi"}, "en"},
		{[]i18n.Locale{"fi"}, "fi"},
	} {
		got, err := (i18n.DefaultMatcher{}).Match(i18n.MatchInput{
			Requested: requested,
			Supported: tc.supported,
			Default:   "fi",
		})
		if err != nil || got != tc.want {
			t.Errorf("lookup with %v = %q, %v; want %q", tc.supported, got, err, tc.want)
		}
	}
}
