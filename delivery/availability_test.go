package delivery_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/delivery"
)

func availabilityTemplate(locale string, channel delivery.Channel, version uint64) delivery.Template {
	return delivery.Template{
		ID: "verify", Version: version, Channel: channel, Locale: locale,
		Body: "synthetic", ContentType: "text/plain", MaxRenderedBytes: 128,
	}
}

func TestTemplateAvailableLocalesBindsVersionAndChannel(t *testing.T) {
	renderer, err := delivery.NewTemplateRenderer([]delivery.Template{
		availabilityTemplate("fi", delivery.ChannelEmail, 1),
		availabilityTemplate("en", delivery.ChannelEmail, 1),
		availabilityTemplate("de", delivery.ChannelEmail, 2),
		availabilityTemplate("sv", delivery.ChannelSMS, 1),
	})
	if err != nil {
		t.Fatal(err)
	}

	locales, err := renderer.AvailableLocales(context.Background(), "verify", 1, delivery.ChannelEmail)
	if err != nil || !slices.Equal(locales, []string{"en", "fi"}) {
		t.Fatalf("email v1 locales: %v, %v", locales, err)
	}
	message := delivery.Message{
		Purpose: "verification", Channel: delivery.ChannelEmail,
		Recipient:  delivery.Recipient{Channel: delivery.ChannelEmail, Address: "person@example.invalid", ScopeDigest: strings.Repeat("a", 64)},
		TemplateID: "verify", TemplateVersion: 1, LocaleChain: []string{locales[1]},
	}
	rendered, err := renderer.Render(context.Background(), message)
	if err != nil || rendered.Locale != "fi" || rendered.Body != "synthetic" {
		t.Fatal("advertised exact locale did not render")
	}

	locales[0] = "changed"
	again, err := renderer.AvailableLocales(context.Background(), "verify", 1, delivery.ChannelEmail)
	if err != nil || !slices.Equal(again, []string{"en", "fi"}) {
		t.Fatal("caller mutation changed catalog availability")
	}
	for _, query := range []struct {
		id      string
		version uint64
		channel delivery.Channel
	}{
		{"missing", 1, delivery.ChannelEmail},
		{"verify", 3, delivery.ChannelEmail},
		{"verify", 2, delivery.ChannelSMS},
	} {
		got, err := renderer.AvailableLocales(context.Background(), query.id, query.version, query.channel)
		if !errors.Is(err, delivery.ErrNotFound) || got != nil {
			t.Fatal("missing exact profile substituted a version or channel")
		}
	}
}

func TestTemplateAvailableLocalesRejectsInvalidOrCancelledQuery(t *testing.T) {
	renderer, err := delivery.NewTemplateRenderer([]delivery.Template{availabilityTemplate("en", delivery.ChannelEmail, 1)})
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []struct {
		id      string
		version uint64
		channel delivery.Channel
	}{
		{"", 1, delivery.ChannelEmail},
		{strings.Repeat("a", 129), 1, delivery.ChannelEmail},
		{"bad\nname", 1, delivery.ChannelEmail},
		{"verify", 0, delivery.ChannelEmail},
		{"verify", 1, 0},
	} {
		got, err := renderer.AvailableLocales(context.Background(), query.id, query.version, query.channel)
		if !errors.Is(err, delivery.ErrInvalidInput) || got != nil {
			t.Fatal("invalid availability query accepted")
		}
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if got, err := renderer.AvailableLocales(nil, "verify", 1, delivery.ChannelEmail); !errors.Is(err, delivery.ErrInvalidInput) || got != nil {
		t.Fatal("nil context accepted")
	}
	var zero delivery.TemplateRenderer
	for _, uninitialized := range []*delivery.TemplateRenderer{nil, &zero} {
		if got, err := uninitialized.AvailableLocales(context.Background(), "verify", 1, delivery.ChannelEmail); !errors.Is(err, delivery.ErrInvalidInput) || got != nil {
			t.Fatal("uninitialized renderer accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := renderer.AvailableLocales(ctx, "verify", 1, delivery.ChannelEmail); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancelled query returned availability")
	}
}
