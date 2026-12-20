package delivery_test

import (
	"context"
	"fmt"
	"strings"

	"github.com/faustbrian/go-identity/delivery"
)

func ExampleMessage_Validate() {
	message := delivery.Message{
		Purpose: "email-verification", Channel: delivery.ChannelEmail,
		Recipient: delivery.Recipient{
			Channel: delivery.ChannelEmail, Address: "person@example.invalid",
			ScopeDigest: strings.Repeat("a", 64), // synthetic; workflow derives real binding
		},
		TemplateID: "verify", TemplateVersion: 1, LocaleChain: []string{"en"},
		Variables: []delivery.TemplateVariable{{Name: "name", Kind: "text", TextValue: "synthetic"}},
	}
	fmt.Println(message.Validate() == nil)
	fmt.Println(message)
	// Output:
	// true
	// delivery(redacted)
}

func ExampleTemplateRenderer_AvailableLocales() {
	renderer, err := delivery.NewTemplateRenderer([]delivery.Template{
		{ID: "verify", Version: 1, Channel: delivery.ChannelEmail, Locale: "fi", Body: "Vahvista", ContentType: "text/plain", MaxRenderedBytes: 128},
		{ID: "verify", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "Verify", ContentType: "text/plain", MaxRenderedBytes: 128},
	})
	if err != nil {
		panic(err)
	}
	locales, err := renderer.AvailableLocales(context.Background(), "verify", 1, delivery.ChannelEmail)
	if err != nil {
		panic(err)
	}
	// Use availability as metadata, not as the caller's locale preference order.
	fmt.Println(locales)
	// Output: [en fi]
}
