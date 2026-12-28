package i18n

import (
	"context"
	"errors"
	"testing"
)

// NewCatalog refuses a malformed locale, an empty or oversized message list
// and a malformed template before copying anything.
func TestNewCatalogRefusesMalformedInput(t *testing.T) {
	valid := []Message{{ID: "m", Template: "x"}}
	if _, err := NewCatalog("en_", valid); !errors.As(err, new(InvalidLocaleError)) {
		t.Fatal("malformed locale accepted", err)
	}
	if _, err := NewCatalog("en", nil); !errors.As(err, new(CatalogConflictError)) {
		t.Fatal("empty catalog accepted", err)
	}
	if _, err := NewCatalog("en", make([]Message, 10001)); !errors.As(err, new(CatalogConflictError)) {
		t.Fatal("oversized catalog accepted", err)
	}
	if _, err := NewCatalog("en", []Message{{ID: "m", Template: "{{"}}); !errors.As(err, new(CatalogConflictError)) {
		t.Fatal("malformed template accepted", err)
	}
	catalog, err := NewCatalog("en-us", valid)
	if err != nil || catalog.Locale != "en-US" || catalog.Version != 1 {
		t.Fatal("canonical catalog construction", catalog.Locale, err)
	}
}

// I18nResolve returns the resolver's classified failure with no result, and
// NewResolver refuses catalogs that do not compile.
func TestI18nResolveFailureAndResolverCatalogRefusal(t *testing.T) {
	resolver, _, _, original := resolverFixture(t)
	out, err := resolver.I18nResolve(context.Background(), I18nResolveRequest{Input: ResolveInput{Default: "en", Error: errors.New("untyped")}})
	if err == nil || out.Localized.Locale != "" || out.Localized.Code != "" {
		t.Fatal("untyped error localized", err)
	}
	ok, err := resolver.I18nResolve(context.Background(), I18nResolveRequest{Input: ResolveInput{Default: "en", Error: original}})
	if err != nil || ok.Localized.Locale != "en" || !errors.Is(ok.Localized, original) {
		t.Fatal("typed error not localized", err)
	}
	store := preferenceStoreFixture{}
	if r, err := NewResolver([]Catalog{{Locale: "en", Version: 1, Messages: []Message{{ID: "m", Template: "{{"}}}}, []string{"en"}, NewErrorRegistry(), store); !errors.As(err, new(CatalogConflictError)) || r != nil {
		t.Fatal("malformed catalogs composed a resolver", err)
	}
}

// ResolveMessage validates header semantics even when a preference wins:
// duplicate ranges fail the whole resolution with no result.
func TestResolveMessageRefusesDuplicateHeaderRanges(t *testing.T) {
	store, err := NewCatalogStore([]Catalog{{Locale: "en", Version: 1, Messages: []Message{{ID: "m", Template: "x"}}}, {Locale: "fi", Version: 1, Messages: []Message{{ID: "m", Template: "y"}}}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := store.ResolveMessage(context.Background(), MessageResolveInput{MessageID: "m", Explicit: "fi", AcceptLanguage: "en,en", Default: "en"})
	if !errors.As(err, new(InvalidLocaleError)) || out.Message != "" {
		t.Fatal("duplicate header ranges resolved", out.Message, err)
	}
}
