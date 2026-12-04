package i18n_test

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
)

func BenchmarkDefaultMatcher_Match(b *testing.B) {
	supported := []i18n.Locale{"en", "fi", "sv", "de"}
	for _, scenario := range []struct {
		name      string
		requested []string
		want      i18n.Locale
	}{
		{name: "exact", requested: []string{"fi"}, want: "fi"},
		{name: "weighted", requested: []string{"en;q=0.8", "de;q=0.9"}, want: "de"},
		{name: "regional_fallback", requested: []string{"sv-FI", "en;q=0.8"}, want: "sv"},
		{name: "configured_default", requested: []string{"fr-FR"}, want: "en"},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			matcher := i18n.DefaultMatcher{}
			input := i18n.MatchInput{
				Requested: scenario.requested,
				Supported: supported,
				Default:   "en",
			}
			b.ReportAllocs()
			for b.Loop() {
				locale, err := matcher.Match(input)
				if err != nil {
					b.Fatal(err)
				}
				if locale != scenario.want {
					b.Fatalf("locale = %q, want %q", locale, scenario.want)
				}
			}
		})
	}
}

func BenchmarkCatalogStore_Render(b *testing.B) {
	store, err := i18n.NewCatalogStore([]i18n.Catalog{{
		Locale:  "en",
		Version: 1,
		Messages: []i18n.Message{{
			ID:       "attempts",
			Template: `{{value "count" "plain-text"}} {{plural "count" "one" "attempt" "other" "attempts"}}`,
			Placeholders: []i18n.ParameterSpec{{
				Name:    "count",
				Kind:    identity.AttributeInt64,
				Context: i18n.ParameterPlainText,
			}},
		}},
	}})
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	parameters := []i18n.Parameter{{
		Name:    "count",
		Value:   identity.AttributeScalar{Kind: identity.AttributeInt64, Int64: 2},
		Context: i18n.ParameterPlainText,
	}}
	b.ReportAllocs()
	for b.Loop() {
		result, err := store.Render(ctx, "en", "attempts", parameters)
		if err != nil {
			b.Fatal(err)
		}
		if result.Locale != "en" || result.Version != 1 || result.Message != "2 attempts" {
			b.Fatalf("rendered locale=%q version=%d message=%q, want en version=1 message=%q", result.Locale, result.Version, result.Message, "2 attempts")
		}
	}
}
