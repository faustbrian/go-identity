package i18n_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
)

func publicMessageCatalog(t *testing.T) *i18n.CatalogStore {
	t.Helper()
	schema := []i18n.ParameterSpec{{Name: "name", Kind: identity.AttributeString, Context: i18n.ParameterHTML}}
	store, err := i18n.NewCatalogStore([]i18n.Catalog{
		{Locale: "en", Version: 1, Messages: []i18n.Message{{ID: "welcome", Template: `Welcome {{value "name" "html"}}`, Placeholders: schema}}},
		{Locale: "fi", Version: 1, Messages: []i18n.Message{{ID: "welcome", Template: `Tervetuloa {{value "name" "html"}}`, Placeholders: schema}}},
		{Locale: "sv", Version: 1, Messages: []i18n.Message{{ID: "other", Template: "Annat"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func publicMessageInput() i18n.MessageResolveInput {
	return i18n.MessageResolveInput{
		MessageID: "welcome", Default: "en", Fallbacks: []i18n.Locale{"en", "fi"},
		Parameters: []i18n.Parameter{{Name: "name", Context: i18n.ParameterHTML,
			Value: identity.AttributeScalar{Kind: identity.AttributeString, String: "<reader>"}}},
	}
}

func TestPublicMessageResolutionNegotiatesWithoutFabricatedError(t *testing.T) {
	store := publicMessageCatalog(t)
	for _, tc := range []struct {
		name, explicit, session, cookie, header, want string
	}{
		{"explicit regional", "fi-FI", "en", "en", "en", "fi"},
		{"stored preference", "de", "fi", "en", "en", "fi"},
		{"trusted cookie", "", "", "fi", "en", "fi"},
		{"weighted header", "", "", "", "en;q=0.2,fi-FI;q=0.9", "fi"},
		{"unsupported header fallback", "", "", "", "de-DE", "en"},
		{"missing translation preference", "sv", "fi", "en", "en", "fi"},
		{"higher priority overrides exclusion", "fi-FI", "", "", "fi;q=0,en", "fi"},
		{"default", "", "", "", "", "en"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := publicMessageInput()
			input.Explicit, input.Session, input.Cookie, input.AcceptLanguage = tc.explicit, tc.session, tc.cookie, tc.header
			result, err := store.ResolveMessage(t.Context(), input)
			want := "Welcome <reader>"
			if tc.want == "fi" {
				want = "Tervetuloa <reader>"
			}
			if err != nil || string(result.Locale) != tc.want || result.Version != 1 || result.Message != want {
				t.Fatalf("ResolveMessage = locale %q, version %d, error %v; want locale %q and exact translated preview", result.Locale, result.Version, err, tc.want)
			}
			if !reflect.DeepEqual(result.Parameters, input.Parameters) || len(result.Parts) != 2 || result.Parts[1].Parameter == nil || *result.Parts[1].Parameter != input.Parameters[0] {
				t.Fatal("resolved message lost unescaped typed parameter boundaries")
			}
			result.Parameters[0].Value.String = "changed"
			result.Parts[1].Parameter.Value.String = "changed"
			if input.Parameters[0].Value.String != "<reader>" {
				t.Fatal("resolved message aliases the caller's parameters")
			}
		})
	}

	input := publicMessageInput()
	input.Default, input.Fallbacks = "sv", []i18n.Locale{"sv", "fi", "en"}
	result, err := store.ResolveMessage(t.Context(), input)
	if err != nil || result.Locale != "fi" || result.Message != "Tervetuloa <reader>" {
		t.Fatal("missing default translation did not use the first configured available fallback")
	}
	// The exact-locale renderer remains strict for consumers that do not opt in.
	if _, err := store.Render(t.Context(), "sv", input.MessageID, input.Parameters); !errors.Is(err, i18n.MissingMessageError{}) {
		t.Fatal("ordinary rendering silently negotiated a different locale")
	}
	input = publicMessageInput()
	input.Fallbacks, input.AcceptLanguage = nil, "de-DE"
	if result, err := store.ResolveMessage(t.Context(), input); err != nil || result.Locale != "en" {
		t.Fatal("omitted fallback chain did not retain the explicit default")
	}
}

func TestPublicMessageResolutionDeniesInvalidOrExcludedRequests(t *testing.T) {
	store := publicMessageCatalog(t)
	for _, tc := range []struct {
		name string
		edit func(*i18n.MessageResolveInput)
		want error
	}{
		{"all excluded", func(in *i18n.MessageResolveInput) { in.AcceptLanguage = "*;q=0" }, i18n.NoAcceptableLocaleError{}},
		{"only translated locales excluded", func(in *i18n.MessageResolveInput) { in.AcceptLanguage = "en;q=0,fi;q=0" }, i18n.NoAcceptableLocaleError{}},
		{"malformed lower priority cookie", func(in *i18n.MessageResolveInput) { in.Explicit, in.Cookie = "fi", "en_US" }, i18n.InvalidLocaleError{}},
		{"malformed lower priority header", func(in *i18n.MessageResolveInput) { in.Explicit, in.AcceptLanguage = "fi", "en;q=2" }, i18n.InvalidLocaleError{}},
		{"oversized locale", func(in *i18n.MessageResolveInput) { in.Explicit = strings.Repeat("a", 65) }, i18n.InvalidLocaleError{}},
		{"unsupported default", func(in *i18n.MessageResolveInput) { in.Default = "de" }, i18n.InvalidLocaleError{}},
		{"default outside fallback chain", func(in *i18n.MessageResolveInput) { in.Fallbacks = []i18n.Locale{"fi"} }, i18n.InvalidLocaleError{}},
		{"unsupported fallback", func(in *i18n.MessageResolveInput) { in.Fallbacks = []i18n.Locale{"en", "de"} }, i18n.InvalidLocaleError{}},
		{"duplicate fallback", func(in *i18n.MessageResolveInput) { in.Fallbacks = []i18n.Locale{"en", "en"} }, i18n.InvalidLocaleError{}},
		{"noncanonical fallback", func(in *i18n.MessageResolveInput) { in.Fallbacks = []i18n.Locale{"en", "FI"} }, i18n.InvalidLocaleError{}},
		{"too many fallbacks", func(in *i18n.MessageResolveInput) { in.Fallbacks = make([]i18n.Locale, 17) }, i18n.InvalidLocaleError{}},
		{"missing message", func(in *i18n.MessageResolveInput) { in.MessageID = "absent" }, i18n.MissingMessageError{}},
		{"invalid message identity", func(in *i18n.MessageResolveInput) { in.MessageID = "../welcome" }, i18n.MissingMessageError{}},
		{"no fallback translation", func(in *i18n.MessageResolveInput) { in.MessageID = "other" }, i18n.MissingMessageError{}},
		{"missing parameter", func(in *i18n.MessageResolveInput) { in.Parameters = nil }, i18n.MissingParameterError{}},
		{"wrong parameter context", func(in *i18n.MessageResolveInput) { in.Parameters[0].Context = i18n.ParameterPlainText }, i18n.MissingParameterError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := publicMessageInput()
			tc.edit(&input)
			result, err := store.ResolveMessage(t.Context(), input)
			if !errors.Is(err, tc.want) || !reflect.DeepEqual(result, i18n.RenderedMessage{}) {
				t.Fatalf("ResolveMessage returned nonzero result or error %v; want %T", err, tc.want)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, ctx := range []context.Context{nil, ctx} {
		if result, err := store.ResolveMessage(ctx, publicMessageInput()); err == nil || !reflect.DeepEqual(result, i18n.RenderedMessage{}) {
			t.Fatal("invalid or cancelled context returned public text")
		}
	}
	for _, store := range []*i18n.CatalogStore{nil, new(i18n.CatalogStore)} {
		if result, err := store.ResolveMessage(t.Context(), publicMessageInput()); !errors.Is(err, i18n.CatalogConflictError{}) || !reflect.DeepEqual(result, i18n.RenderedMessage{}) {
			t.Fatal("unconfigured catalog store returned public text")
		}
	}
	input := publicMessageInput()
	if strings.Contains(fmt.Sprintf("%+v", input), "<reader>") {
		t.Fatal("message resolution input formatting disclosed a parameter")
	}
}

func TestPublicMessageResolutionUsesOneCatalogSnapshot(t *testing.T) {
	catalogs := func(version uint64) []i18n.Catalog {
		return []i18n.Catalog{
			{Locale: "en", Version: version, Messages: []i18n.Message{{ID: "welcome", Template: "Welcome"}}},
			{Locale: "fi", Version: version, Messages: []i18n.Message{{ID: "welcome", Template: fmt.Sprintf("Tervetuloa %d", version)}}},
		}
	}
	store, err := i18n.NewCatalogStore(catalogs(1))
	if err != nil {
		t.Fatal(err)
	}
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for range 32 {
				result, err := store.ResolveMessage(t.Context(), i18n.MessageResolveInput{MessageID: "welcome", Explicit: "fi-FI", Default: "en"})
				if err != nil || result.Locale != "fi" || result.Version < 1 || result.Version > 8 || result.Message != fmt.Sprintf("Tervetuloa %d", result.Version) {
					t.Error("negotiation/rendering mixed catalog snapshots", err)
				}
			}
		})
	}
	for version := uint64(2); version <= 8; version++ {
		if err := store.Replace(version-1, catalogs(version)); err != nil {
			t.Fatal(err)
		}
	}
	readers.Wait()
}
