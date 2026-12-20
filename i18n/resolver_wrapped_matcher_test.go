package i18n

import (
	"fmt"
	"testing"
)

func TestResolverWrappedNoAcceptableLocalePreservesFallback(t *testing.T) {
	_, registry, catalogs, original := resolverFixture(t)
	matcher := resolverMatcher(func(input MatchInput) (Locale, error) {
		if len(input.Requested) > 0 && input.Requested[0] == "de" {
			return "", fmt.Errorf("private matcher diagnostic: %w", NoAcceptableLocaleError{})
		}
		return (DefaultMatcher{}).Match(input)
	})
	resolver, err := NewConfiguredResolver(ResolverConfig{Registry: registry, Catalogs: catalogs, Matcher: matcher})
	if err != nil {
		t.Fatal(err)
	}
	result, err := resolver.Resolve(t.Context(), ResolveInput{Explicit: "de", AcceptLanguage: "fi", Default: "en", Error: original})
	if err != nil || result.Locale != "fi" {
		t.Fatal("wrapped no-match classification blocked configured fallback", err)
	}
}
