//go:build integration

package reference_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/reference"
)

const (
	referencePhoneResetFinnishCodePrefix = "Salasanan palautuskoodi: "
	referencePhoneResetFinnishLinkPrefix = "Salasanan palautuslinkki: "
)

func TestReferencePostgresPhonePasswordResetDeliveryLocaleHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true,
		phoneTOTP: true, phoneTOTPOnly: true, phonePasswordReset: true,
		phoneResetDeliveryLocales: true, mfaEnrollment: true,
	}, true)
}

func configureReferencePhonePasswordResetLocales(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.PhonePasswordReset == nil || c.HTTPPhonePasswordReset == nil || c.Delivery == nil {
		t.Fatal("phone reset locale journey requires the existing native and HTTP owners")
	}
	native := *c.PhonePasswordReset
	if native.Request.Delivery.RequestLocales || !slices.Equal(native.Request.Delivery.Locales, []string{"en"}) || !slices.Equal(native.Issuance.LocaleChain, []string{"en"}) {
		t.Fatal("phone reset locale fixture did not start from the unchanged English profile")
	}
	selectedDelivery := *c.Delivery
	selectedDelivery.Templates = slices.Clone(c.Delivery.Templates)
	var foundCode, foundLink bool
	for _, original := range c.Delivery.Templates {
		if original.Locale != "en" || original.Channel != delivery.ChannelSMS {
			continue
		}
		var oldPrefix, newPrefix string
		switch {
		case original.ID == native.Issuance.TemplateID && original.Version == uint64(native.Issuance.TemplateVersion):
			if foundCode {
				t.Fatal("phone reset English code template is ambiguous")
			}
			foundCode = true
			oldPrefix, newPrefix = "Phone reset code: ", referencePhoneResetFinnishCodePrefix
		case original.ID == native.Request.Delivery.TemplateID && original.Version == uint64(native.Request.Delivery.TemplateVersion):
			if foundLink {
				t.Fatal("phone reset English link template is ambiguous")
			}
			foundLink = true
			oldPrefix, newPrefix = "Phone reset link: ", referencePhoneResetFinnishLinkPrefix
		default:
			continue
		}
		body, ok := strings.CutPrefix(original.Body, oldPrefix)
		if !ok {
			t.Fatal("phone reset locale fixture lost its existing English template profile")
		}
		finnish := original
		finnish.Locale, finnish.Body = "fi", newPrefix+body
		finnish.RequiredVariables = slices.Clone(original.RequiredVariables)
		finnish.VariableSchema = slices.Clone(original.VariableSchema)
		finnish.AllowedOrigins = slices.Clone(original.AllowedOrigins)
		selectedDelivery.Templates = append(selectedDelivery.Templates, finnish)
	}
	if !foundCode || !foundLink {
		t.Fatal("phone reset locale fixture requires both actual English SMS templates")
	}
	native.Request.Delivery.RequestLocales = true
	native.Request.Delivery.Locales = []string{"en", "fi"}
	native.Issuance.LocaleChain = []string{"en", "fi"}
	c.PhonePasswordReset, c.Delivery = &native, &selectedDelivery
}

type referencePhoneResetDeliveryLocaleProfile struct {
	acceptLanguage, codePrefix, linkPrefix string
}

func referencePhoneResetLocaleProfile(t *testing.T, c reference.StoreConfiguration) referencePhoneResetDeliveryLocaleProfile {
	t.Helper()
	if c.PhonePasswordReset == nil {
		t.Fatal("phone reset locale observation has no native configuration")
	}
	profile := referencePhoneResetDeliveryLocaleProfile{codePrefix: "Phone reset code: ", linkPrefix: "Phone reset link: "}
	native := c.PhonePasswordReset
	if !native.Request.Delivery.RequestLocales {
		return profile
	}
	if !slices.Equal(native.Request.Delivery.Locales, []string{"en", "fi"}) || !slices.Equal(native.Issuance.LocaleChain, native.Request.Delivery.Locales) {
		t.Fatal("phone reset locale observation requires one shared native en,fi allowlist")
	}
	profile.acceptLanguage = "fi-FI"
	profile.codePrefix, profile.linkPrefix = referencePhoneResetFinnishCodePrefix, referencePhoneResetFinnishLinkPrefix
	return profile
}

func (p referencePhoneResetDeliveryLocaleProfile) applyRequestLanguage(r *http.Request) {
	if r.URL.Path == "/v1/phone/password-reset-request" && p.acceptLanguage != "" {
		r.Header.Set("Accept-Language", p.acceptLanguage)
	}
}

func (referencePhoneResetDeliveryLocaleProfile) assertAcknowledgment(t *testing.T, response *http.Response) {
	t.Helper()
	if response.Header.Get("Content-Language") != "" || strings.Contains(strings.ToLower(response.Header.Get("Vary")), "accept-language") {
		t.Fatal("phone reset delivery language changed the public acknowledgment")
	}
}
