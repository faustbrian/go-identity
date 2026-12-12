package phone_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/phone"
)

func TestPhoneResetRequestDeliveryLocalesPreserveLegacyAndBoundedInput(t *testing.T) {
	for name, locales := range map[string][]string{
		"legacy nil":        nil,
		"legacy empty":      {},
		"ordered fallback":  {"fi", "en"},
		"script and region": {"zh-Hant-TW"},
		"eight entries":     {"en", "fi", "sv", "da", "de", "fr", "es", "it"},
		"35 bytes":          {strings.Repeat("a", 35)},
	} {
		t.Run(name, func(t *testing.T) {
			spec := resetRequestSpec(t)
			spec.DeliveryLocales = locales
			if err := spec.Validate(); err != nil {
				t.Fatal("bounded pre-negotiated locale chain rejected", err)
			}
			request, err := phone.NewPasswordResetRequestRequest(spec)
			if err != nil {
				t.Fatal("bounded locale request rejected", err)
			}
			got, err := request.Bindings()
			if err != nil || !reflect.DeepEqual(got.DeliveryLocales, locales) {
				t.Fatal("locale chain or legacy representation changed", err)
			}
		})
	}
}

func TestPhoneResetRequestDeliveryLocalesOwnOrderedCopies(t *testing.T) {
	spec := resetRequestSpec(t)
	spec.DeliveryLocales = []string{"fi", "en", "zh-Hant-TW"}
	request, err := phone.NewPasswordResetRequestRequest(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.DeliveryLocales[0] = "sv"

	first, err := request.Bindings()
	want := []string{"fi", "en", "zh-Hant-TW"}
	if err != nil || !reflect.DeepEqual(first.DeliveryLocales, want) {
		t.Fatal("construction retained caller-owned locale storage", err)
	}
	first.DeliveryLocales[1] = "de"
	second, err := request.Bindings()
	if err != nil || !reflect.DeepEqual(second.DeliveryLocales, want) {
		t.Fatal("projection exposed retained locale storage", err)
	}
}

func TestPhoneResetRequestDeliveryLocalesRejectMalformedOrUnboundedInput(t *testing.T) {
	for name, locales := range map[string][]string{
		"empty entry":   {""},
		"duplicate":     {"fi", "fi"},
		"header weight": {"fi;q=1"},
		"header list":   {"fi,en"},
		"wildcard":      {"*"},
		"whitespace":    {" fi"},
		"control":       {"fi\r\n"},
		"non-ASCII":     {"ä"},
		"underscore":    {"en_US"},
		"36 bytes":      {strings.Repeat("a", 36)},
		"nine entries":  {"en", "fi", "sv", "da", "de", "fr", "es", "it", "pt"},
	} {
		t.Run(name, func(t *testing.T) {
			spec := resetRequestSpec(t)
			spec.DeliveryLocales = locales
			if err := spec.Validate(); !errors.Is(err, phone.ErrInvalidPasswordReset) {
				t.Fatal("malformed locale chain did not return the redacted reset error", err)
			}
			request, err := phone.NewPasswordResetRequestRequest(spec)
			if !errors.Is(err, phone.ErrInvalidPasswordReset) {
				t.Fatal("malformed locale construction did not return the redacted reset error", err)
			}
			if _, err := request.Bindings(); !errors.Is(err, phone.ErrInvalidPasswordReset) {
				t.Fatal("rejected locale construction retained usable custody", err)
			}
		})
	}
}
