package postgres

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func phoneResetLocaleConfig(t *testing.T, enabled bool) PhonePasswordResetIssuerConfig {
	t.Helper()
	codec, _, _, _, _ := phoneRecoveryCommandFixture(t)
	request, _ := phoneResetIssuanceRecordFixture(t)
	templates := preparedSendTemplates("English {{.code}}")
	templates[0].Channel, templates[0].Subject = delivery.ChannelSMS, ""
	finnish := templates[0]
	finnish.Locale, finnish.Body = "fi", "Suomi {{.code}}"
	return PhonePasswordResetIssuerConfig{
		Store:    ContributorConfig{Schema: "otp_store", Codec: codec, GlobalAuthorityID: "deployment", UserPolicyNamespace: "users", LockoutKey: [32]byte{0x61}, PreAuth: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, PreAuthCookieKeys: map[uint32][]byte{3: bytes.Repeat([]byte{0x56}, 32)}},
		Delivery: issuanceDeliveryOwner(t), Policy: request.policy,
		TemplateID: "otp-code", TemplateVersion: 1, ProviderVersion: 1,
		LocaleChain: []string{"en", "fi"}, Templates: append(templates, finnish), RequestLocales: enabled,
	}
}

func TestPhoneResetDeliveryLocaleFieldFreezesStrictOrderedSelection(t *testing.T) {
	config := phoneResetLocaleConfig(t, true)
	issuer, err := NewPhonePasswordResetIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	config.LocaleChain[0] = "de"
	for _, tc := range []struct {
		name    string
		locales []string
		want    string
	}{
		{"explicit-default", nil, `["en","fi"]`},
		{"ordered-selection", []string{"fi", "en"}, `["fi","en"]`},
		{"supported-subset", []string{"fi"}, `["fi"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			field, err := issuer.DeliveryLocaleField(tc.locales)
			if err != nil || field.Name != "phone.reset.delivery-locales" || field.Value.Kind != identity.FeatureBytes || string(field.Value.Bytes) != tc.want {
				t.Fatal("locale field did not preserve the frozen effective chain", err)
			}
			if len(tc.locales) != 0 {
				tc.locales[0] = "de"
				if string(field.Value.Bytes) != tc.want {
					t.Fatal("locale field aliases caller storage")
				}
			}
		})
	}
	for name, locales := range map[string][]string{
		"unsupported": {"de"}, "duplicate": {"fi", "fi"}, "noncanonical": {"FI"},
		"blank": {""}, "header": {"fi,en;q=0.8"}, "control": {"fi\r\n"},
		"oversized-entry": {strings.Repeat("a", 36)},
		"oversized-chain": {"en", "fi", "en", "fi", "en", "fi", "en", "fi", "en"},
	} {
		t.Run(name, func(t *testing.T) {
			field, err := issuer.DeliveryLocaleField(locales)
			if !errors.Is(err, ErrInvalidCommand) || field.Name != "" || len(field.Value.Bytes) != 0 {
				t.Fatal("invalid locale selection produced a usable field")
			}
		})
	}
	first, _ := issuer.DeliveryLocaleField(nil)
	clear(first.Value.Bytes)
	second, _ := issuer.DeliveryLocaleField(nil)
	if string(second.Value.Bytes) != `["en","fi"]` {
		t.Fatal("returned field aliases issuer defaults")
	}
}

func TestPhoneResetDeliveryLocaleFieldIsDefaultOff(t *testing.T) {
	issuer, err := NewPhonePasswordResetIssuer(phoneResetLocaleConfig(t, false))
	if err != nil {
		t.Fatal(err)
	}
	field, err := issuer.DeliveryLocaleField(nil)
	if err != nil || field.Name != "" || len(field.Value.Bytes) != 0 {
		t.Fatal("default-off policy added a request field", err)
	}
	if _, err := issuer.DeliveryLocaleField([]string{"fi"}); !errors.Is(err, ErrInvalidCommand) {
		t.Fatal("default-off policy accepted request selection")
	}
	var zero *PhonePasswordResetIssuer
	if field, err := zero.DeliveryLocaleField(nil); err == nil || field.Name != "" {
		t.Fatal("zero issuer supplied a locale field")
	}
}

func TestPhoneResetRequestLocaleConfigurationBindsOptIn(t *testing.T) {
	config := phoneResetLocaleConfig(t, false)
	legacy, err := NewPhonePasswordResetIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := legacy.Configuration()
	config.RequestLocales = true
	selected, err := NewPhonePasswordResetIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	optedIn, _ := selected.Configuration()
	if optedIn == before {
		t.Fatal("locale opt-in can restore under the default-off configuration")
	}
	config.RequestLocales = false
	restarted, err := NewPhonePasswordResetIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := restarted.Configuration()
	if before != after {
		t.Fatal("default-off configuration changed across reconstruction")
	}
}

func TestPhoneResetRequestLocalesRejectsNoncanonicalConfiguredTemplateLocale(t *testing.T) {
	config := phoneResetLocaleConfig(t, true)
	config.LocaleChain = []string{"FI"}
	config.Templates = config.Templates[1:]
	config.Templates[0].Locale = "FI"
	issuer, err := NewPhonePasswordResetIssuer(config)
	if !errors.Is(err, ErrInvalidConfiguration) || issuer != nil {
		t.Fatal("opted-in issuer accepted a noncanonical configured locale with a matching template")
	}
}

func TestPhoneResetDefaultOffRetainsNoncanonicalConfiguredTemplateLocale(t *testing.T) {
	config := phoneResetLocaleConfig(t, false)
	config.LocaleChain = []string{"FI"}
	config.Templates = config.Templates[1:]
	config.Templates[0].Locale = "FI"
	issuer, err := NewPhonePasswordResetIssuer(config)
	if err != nil || issuer == nil {
		t.Fatal("default-off issuer changed retained configured-locale acceptance", err)
	}
	field, err := issuer.DeliveryLocaleField(nil)
	if err != nil || field.Name != "" {
		t.Fatal("default-off issuer added a locale field", err)
	}
}
