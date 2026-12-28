package i18n

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// stepContext reports no error for the first n Err calls, then Canceled, so a
// render can be cancelled between its parts.
type stepContext struct {
	context.Context
	n *int
}

func (c stepContext) Err() error {
	if *c.n <= 0 {
		return context.Canceled
	}
	*c.n--
	return nil
}

func scalarString(s string) identity.AttributeScalar {
	return identity.AttributeScalar{Kind: identity.AttributeString, String: s}
}

// Nil and zero stores, nil contexts and stale or malformed replacements are
// conflicts, and a failed Replace leaves the published snapshot readable.
func TestCatalogStoreNilZeroAndRejectedReplacement(t *testing.T) {
	var nilStore *CatalogStore
	if err := nilStore.Replace(1, catalogFixture(2)); !errors.As(err, new(CatalogConflictError)) {
		t.Fatal("nil store replaced", err)
	}
	if locales, version := nilStore.Locales(); locales != nil || version != 0 {
		t.Fatal("nil store reported locales")
	}
	zero := &CatalogStore{}
	if locales, version := zero.Locales(); locales != nil || version != 0 {
		t.Fatal("zero store reported locales")
	}
	if _, err := zero.Render(context.Background(), "en", "attempts", countParameter(1)); !errors.As(err, new(CatalogConflictError)) {
		t.Fatal("zero store rendered", err)
	}
	if err := zero.Replace(1, catalogFixture(2)); !errors.As(err, new(CatalogConflictError)) {
		t.Fatal("zero store replaced", err)
	}
	store, err := NewCatalogStore(catalogFixture(1))
	if err != nil {
		t.Fatal(err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := store.Render(nil, "en", "attempts", countParameter(1)); !errors.As(err, new(CatalogConflictError)) {
		t.Fatal("nil context rendered", err)
	}
	if err := store.Replace(0, catalogFixture(2)); !errors.As(err, new(CatalogConflictError)) {
		t.Fatal("zero expected version replaced", err)
	}
	if err := store.Replace(1, nil); !errors.As(err, new(CatalogConflictError)) {
		t.Fatal("empty successor replaced", err)
	}
	if locales, version := store.Locales(); version != 1 || len(locales) != 2 || locales[0] != "en" || locales[1] != "fi" {
		t.Fatal("failed replacement changed the snapshot", locales, version)
	}
}

// Each malformed catalog or template is a conflict at construction.
func TestCatalogCompileRejectsMalformedInput(t *testing.T) {
	plain := []ParameterSpec{{Name: "name", Kind: identity.AttributeString, Context: ParameterPlainText}}
	count := []ParameterSpec{{Name: "count", Kind: identity.AttributeInt64, Context: ParameterPlainText}}
	flag := []ParameterSpec{{Name: "flag", Kind: identity.AttributeBool, Context: ParameterPlainText}}
	one := func(template string, schema []ParameterSpec) []Catalog {
		return []Catalog{{Locale: "en", Version: 1, Messages: []Message{{ID: "m", Template: template, Placeholders: schema}}}}
	}
	big := make([]Catalog, 257)
	for i := range big {
		big[i] = one("x", nil)[0]
	}
	cases := map[string][]Catalog{
		"too many catalogs":      big,
		"zero version":           {{Locale: "en", Version: 0, Messages: []Message{{ID: "m", Template: "x"}}}},
		"mixed versions":         {one("x", nil)[0], {Locale: "fi", Version: 2, Messages: []Message{{ID: "m", Template: "x"}}}},
		"no messages":            {{Locale: "en", Version: 1}},
		"non-canonical locale":   {{Locale: "EN", Version: 1, Messages: []Message{{ID: "m", Template: "x"}}}},
		"duplicate locale":       {one("x", nil)[0], one("x", nil)[0]},
		"unstable message id":    {{Locale: "en", Version: 1, Messages: []Message{{ID: "bad id", Template: "x"}}}},
		"duplicate message":      {{Locale: "en", Version: 1, Messages: []Message{{ID: "m", Template: "x"}, {ID: "m", Template: "y"}}}},
		"empty template":         one("", nil),
		"invalid utf8":           one("\xff", nil),
		"unparsable template":    one("{{", nil),
		"non-action node":        one(`{{if true}}x{{end}}`, nil),
		"declared variable":      one(`{{$x := value "name" "plain-text"}}`, plain),
		"too few arguments":      one(`{{value}}`, plain),
		"non-identifier":         one(`{{"name" "x"}}`, plain),
		"non-string argument":    one(`{{value 1 "plain-text"}}`, plain),
		"unknown parameter":      one(`{{value "other" "plain-text"}}`, plain),
		"wrong value context":    one(`{{value "name" "html"}}`, plain),
		"plural on string":       one(`{{plural "name" "one" "a" "other" "b"}}`, plain),
		"select on int":          one(`{{select "count" "a" "b" "other" "c"}}`, count),
		"even plural arity":      one(`{{plural "count" "one" "a" "other"}}`, count),
		"invalid plural key":     one(`{{plural "count" "lots" "a" "other" "b"}}`, count),
		"invalid bool key":       one(`{{select "flag" "yes" "a" "other" "b"}}`, flag),
		"empty choice key":       one(`{{select "name" "" "a" "other" "b"}}`, plain),
		"duplicate choice":       one(`{{select "name" "a" "x" "a" "y" "other" "z"}}`, plain),
		"missing other":          one(`{{select "name" "a" "x" "b" "y"}}`, plain),
		"unknown function":       one(`{{upper "name" "x"}}`, plain),
		"builtin function":       one(`{{print "name" "x"}}`, plain),
		"unused placeholder":     one("x", plain),
		"schema mismatch":        {one(`{{value "name" "plain-text"}}`, plain)[0], {Locale: "fi", Version: 1, Messages: []Message{{ID: "m", Template: `{{value "count" "plain-text"}}`, Placeholders: count}}}},
		"oversized template":     one(strings.Repeat("x", 8193), nil),
		"non-padded plural key":  one(`{{plural "count" "=01" "a" "other" "b"}}`, count),
		"invalid schema context": one(`{{value "name" "plain-text"}}`, []ParameterSpec{{Name: "name", Kind: identity.AttributeString, Context: "script"}}),
	}
	// 1025 maximal templates exceed the 8 MiB catalog bound before compiling.
	heavy := make([]Message, 1025)
	for i := range heavy {
		heavy[i] = Message{ID: MessageID("m" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676))), Template: strings.Repeat("x", 8192)}
	}
	cases["total template bytes"] = []Catalog{{Locale: "en", Version: 1, Messages: heavy}}
	for name, catalogs := range cases {
		if _, err := NewCatalogStore(catalogs); !errors.As(err, new(CatalogConflictError)) {
			t.Errorf("%s: got %v, want CatalogConflictError", name, err)
		}
	}
}

// Select over strings and booleans falls back to other; plural falls back to
// other when the locale's CLDR category has no choice; values of every scalar
// kind render as their canonical text.
func TestCatalogRendersSelectFallbacksAndScalarText(t *testing.T) {
	when := time.Date(2026, 12, 28, 10, 30, 0, 5, time.FixedZone("x", 3600))
	schema := []ParameterSpec{
		{Name: "count", Kind: identity.AttributeInt64, Context: ParameterPlainText},
		{Name: "flag", Kind: identity.AttributeBool, Context: ParameterPlainText},
		{Name: "name", Kind: identity.AttributeString, Context: ParameterPlainText},
		{Name: "when", Kind: identity.AttributeTime, Context: ParameterPlainText},
	}
	template := `{{plural "count" "one" "1" "other" "N"}}|{{select "flag" "true" "T" "other" "F"}}|{{select "name" "a" "A" "other" "?"}}|{{value "flag" "plain-text"}}|{{value "when" "plain-text"}}`
	store, err := NewCatalogStore([]Catalog{{Locale: "ru", Version: 1, Messages: []Message{{ID: "m", Template: template, Placeholders: schema}}}})
	if err != nil {
		t.Fatal(err)
	}
	params := func(count int64, flag bool, name string) []Parameter {
		return []Parameter{
			{Name: "count", Value: identity.AttributeScalar{Kind: identity.AttributeInt64, Int64: count}, Context: ParameterPlainText},
			{Name: "flag", Value: identity.AttributeScalar{Kind: identity.AttributeBool, Bool: flag}, Context: ParameterPlainText},
			{Name: "name", Value: scalarString(name), Context: ParameterPlainText},
			{Name: "when", Value: identity.AttributeScalar{Kind: identity.AttributeTime, Time: when}, Context: ParameterPlainText},
		}
	}
	for _, c := range []struct {
		count int64
		flag  bool
		name  string
		want  string
	}{
		{1, true, "a", "1|T|A|true|2026-12-28T09:30:00.000000005Z"},
		{3, false, "b", "N|F|?|false|2026-12-28T09:30:00.000000005Z"},
	} {
		out, err := store.Render(context.Background(), "ru", "m", params(c.count, c.flag, c.name))
		if err != nil || out.Message != c.want {
			t.Fatalf("count %d: got %q %v, want %q", c.count, out.Message, err, c.want)
		}
	}
}

// Rendering refuses non-canonical locales, unstable IDs, too many parameters
// and empty output, and honours cancellation between parts.
func TestCatalogRenderRefusalsAndCancellation(t *testing.T) {
	schema := []ParameterSpec{{Name: "name", Kind: identity.AttributeString, Context: ParameterPlainText}}
	store, err := NewCatalogStore([]Catalog{{Locale: "en", Version: 1, Messages: []Message{
		{ID: "empty", Template: `{{select "name" "a" "" "other" ""}}`, Placeholders: schema},
		{ID: "two", Template: `a{{value "name" "plain-text"}}`, Placeholders: schema},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	param := []Parameter{{Name: "name", Value: scalarString("a"), Context: ParameterPlainText}}
	ctx := context.Background()
	if _, err := store.Render(ctx, "EN", "two", param); !errors.As(err, new(InvalidLocaleError)) {
		t.Fatal("non-canonical locale rendered", err)
	}
	if _, err := store.Render(ctx, "en", "bad id", param); !errors.As(err, new(MissingMessageError)) {
		t.Fatal("unstable message id rendered", err)
	}
	if _, err := store.Render(ctx, "en", "two", make([]Parameter, 33)); !errors.As(err, new(MissingParameterError)) {
		t.Fatal("33 parameters rendered", err)
	}
	if out, err := store.Render(ctx, "en", "empty", param); !errors.As(err, new(RenderLimitError)) || out.Message != "" {
		t.Fatal("empty render returned a message", err)
	}
	for _, allowed := range []int{1, 3} {
		n := allowed
		out, err := store.Render(stepContext{Context: ctx, n: &n}, "en", "two", param)
		if !errors.Is(err, context.Canceled) || out.Message != "" || out.Parts != nil {
			t.Fatalf("cancellation after %d checks returned %q %v", allowed, out.Message, err)
		}
	}
}
