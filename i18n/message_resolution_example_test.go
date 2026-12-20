package i18n_test

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
)

func ExampleCatalogStore_ResolveMessage() {
	schema := []i18n.ParameterSpec{{Name: "name", Kind: identity.AttributeString, Context: i18n.ParameterHTML}}
	store, err := i18n.NewCatalogStore([]i18n.Catalog{
		{Locale: "en", Version: 1, Messages: []i18n.Message{{ID: "welcome", Template: `Welcome {{value "name" "html"}}`, Placeholders: schema}}},
		{Locale: "fi", Version: 1, Messages: []i18n.Message{{ID: "welcome", Template: `Tervetuloa {{value "name" "html"}}`, Placeholders: schema}}},
	})
	if err != nil {
		panic(err)
	}
	input := i18n.MessageResolveInput{
		MessageID: "welcome", AcceptLanguage: "fi-FI,en;q=0.8", Default: "en",
		Parameters: []i18n.Parameter{{Name: "name", Context: i18n.ParameterHTML,
			Value: identity.AttributeScalar{Kind: identity.AttributeString, String: "<reader>"}}},
	}
	message, err := store.ResolveMessage(context.Background(), input)
	if err != nil {
		panic(err)
	}
	// This HTML text-node consumer escapes the unescaped preview exactly once.
	page := template.Must(template.New("welcome").Parse(`<p>{{.Message}}</p>`))
	var output strings.Builder
	if err := page.Execute(&output, message); err != nil {
		panic(err)
	}
	fmt.Println(message.Locale, output.String())
	input.AcceptLanguage = "de-DE"
	message, err = store.ResolveMessage(context.Background(), input)
	if err != nil {
		panic(err)
	}
	fmt.Println(message.Locale, message.Message)
	input.AcceptLanguage = "*;q=0"
	_, err = store.ResolveMessage(context.Background(), input)
	fmt.Println(errors.Is(err, i18n.NoAcceptableLocaleError{}))
	// Output:
	// fi <p>Tervetuloa &lt;reader&gt;</p>
	// en Welcome <reader>
	// true
}
