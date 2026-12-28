package i18n

import (
	"context"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func twoParameterSchema() ParameterSchema {
	return ParameterSchema{Parameters: []ParameterSpec{
		{Name: "b", Kind: identity.AttributeString, Context: ParameterPlainText},
		{Name: "a", Kind: identity.AttributeString, Context: ParameterPlainText},
	}}
}

// Construction refuses absent owners, a zero store and invalid aliases. A
// second composition over the same store inherits the first one's admitted
// schemas, locales and translations: an equal schema composes, a different
// one conflicts. A registered message absent from every fallback is refused.
func TestConfiguredResolverConstructionAndSharedAdmission(t *testing.T) {
	if r, err := NewConfiguredResolver(ResolverConfig{}); !errors.As(err, new(RegistryConflictError)) || r != nil {
		t.Fatal("resolver composed without owners", err)
	}
	if r, err := NewConfiguredResolver(ResolverConfig{Registry: NewErrorRegistry(), Catalogs: &CatalogStore{}}); !errors.As(err, new(CatalogConflictError)) || r != nil {
		t.Fatal("resolver composed over a zero store", err)
	}
	template := `{{value "a" "plain-text"}}{{value "b" "plain-text"}}`
	schema := twoParameterSchema().Parameters
	catalogs := func() *CatalogStore {
		store, err := NewCatalogStore([]Catalog{
			{Locale: "en", Version: 1, Messages: []Message{{ID: "m", Template: template, Placeholders: schema}}},
			{Locale: "fi", Version: 1, Messages: []Message{{ID: "m", Template: template, Placeholders: schema}, {ID: "x", Template: "x"}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	store := catalogs()
	if r, err := NewConfiguredResolver(ResolverConfig{Registry: NewErrorRegistry(), Catalogs: store, Aliases: []LocaleAlias{{Alias: "*", Locale: "en"}}}); !errors.As(err, new(InvalidLocaleError)) || r != nil {
		t.Fatal("resolver composed with an invalid alias", err)
	}
	register := func(id ErrorIdentity, message MessageID, schema ParameterSchema) *ErrorRegistry {
		registry := NewErrorRegistry()
		if err := registry.Register(id, message, schema); err != nil {
			t.Fatal(err)
		}
		return registry
	}
	if _, err := NewConfiguredResolver(ResolverConfig{Registry: register("identity.test.first", "m", twoParameterSchema()), Catalogs: store, Fallbacks: []Locale{"en"}}); err != nil {
		t.Fatal("first composition refused", err)
	}
	if _, err := NewConfiguredResolver(ResolverConfig{Registry: register("identity.test.same", "m", twoParameterSchema()), Catalogs: store}); err != nil {
		t.Fatal("equal-schema second composition refused", err)
	}
	other := ParameterSchema{Parameters: []ParameterSpec{{Name: "a", Kind: identity.AttributeString, Context: ParameterPlainText}}}
	if r, err := NewConfiguredResolver(ResolverConfig{Registry: register("identity.test.other", "m", other), Catalogs: store}); !errors.As(err, new(RegistryConflictError)) || r != nil {
		t.Fatal("conflicting schema for an admitted message composed", err)
	}
	if r, err := NewConfiguredResolver(ResolverConfig{Registry: register("identity.test.x", "x", ParameterSchema{}), Catalogs: catalogs(), Fallbacks: []Locale{"en"}}); !errors.As(err, new(MissingMessageError)) || r != nil {
		t.Fatal("message absent from every fallback composed", err)
	}
}

// Resolve fails closed with the original cause for a nil context, an invalid
// header, cancellation between stages, a matcher failure on a preference, a
// message absent from the default, and an oversized rendering.
func TestResolverResolveFailureStages(t *testing.T) {
	resolver, _, _, original := resolverFixture(t)
	assertFailure := func(name string, out LocalizedError, err error, reason error) {
		t.Helper()
		var failure ResolutionError
		if !errors.As(err, &failure) || !errors.Is(failure.Cause, original) || out.Locale != "" || out.Message != "" {
			t.Fatal(name, "did not fail closed with the original cause", err)
		}
		if reason != nil && !errors.Is(failure.Reason, reason) {
			t.Fatal(name, "reason", failure.Reason)
		}
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	out, err := resolver.Resolve(nil, ResolveInput{Default: "en", Error: original})
	assertFailure("nil context", out, err, RegistryConflictError{})
	out, err = resolver.Resolve(context.Background(), ResolveInput{Default: "en", Error: original, AcceptLanguage: "en,en"})
	assertFailure("duplicate header ranges", out, err, InvalidLocaleError{})
	for _, allowed := range []int{1, 2} {
		n := allowed
		out, err = resolver.Resolve(stepContext{Context: context.Background(), n: &n}, ResolveInput{Default: "en", Error: original, Explicit: "fi"})
		assertFailure("cancellation", out, err, context.Canceled)
	}

	failing := resolverMatcher(func(MatchInput) (Locale, error) { return "", errors.New("matcher diagnostic") })
	registry := NewErrorRegistry()
	if err := registry.Register("identity.test.denied", "denied", ParameterSchema{}); err != nil {
		t.Fatal(err)
	}
	store, err := NewCatalogStore([]Catalog{{Locale: "en", Version: 1, Messages: []Message{{ID: "denied", Template: "Denied"}}}, {Locale: "fi", Version: 1, Messages: []Message{{ID: "denied", Template: "Estetty"}}}})
	if err != nil {
		t.Fatal(err)
	}
	custom, err := NewConfiguredResolver(ResolverConfig{Registry: registry, Catalogs: store, Matcher: failing})
	if err != nil {
		t.Fatal(err)
	}
	out, err = custom.Resolve(context.Background(), ResolveInput{Default: "en", Error: original, Explicit: "fi"})
	assertFailure("preference matcher failure", out, err, MatcherFailureError{})

	who := ParameterSchema{Parameters: []ParameterSpec{{Name: "who", Kind: identity.AttributeString, Context: ParameterPlainText}}}
	wide := NewErrorRegistry()
	if err := wide.Register("identity.test.wide", "wide", who); err != nil {
		t.Fatal(err)
	}
	if err := wide.Register("identity.test.fi", "fionly", ParameterSchema{}); err != nil {
		t.Fatal(err)
	}
	wideStore, err := NewCatalogStore([]Catalog{
		{Locale: "en", Version: 1, Messages: []Message{{ID: "wide", Template: strings.Repeat("x", 8160) + `{{value "who" "plain-text"}}`, Placeholders: who.Parameters}}},
		{Locale: "fi", Version: 1, Messages: []Message{{ID: "fionly", Template: "vain"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	wideResolver, err := NewConfiguredResolver(ResolverConfig{Registry: wide, Catalogs: wideStore})
	if err != nil {
		t.Fatal(err)
	}
	long := &registryError{identity: "identity.test.wide", params: []SafeParameter{{Name: "who", Value: identity.AttributeScalar{Kind: identity.AttributeString, String: strings.Repeat("y", 64)}, Context: ParameterPlainText}}}
	original = long
	out, err = wideResolver.Resolve(context.Background(), ResolveInput{Default: "en", Error: long})
	assertFailure("oversized rendering", out, err, RenderLimitError{})
	fiOnly := &registryError{identity: "identity.test.fi"}
	original = fiOnly
	out, err = wideResolver.Resolve(context.Background(), ResolveInput{Default: "en", Error: fiOnly})
	assertFailure("message absent from the default", out, err, MissingMessageError{})
}
