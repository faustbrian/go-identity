package otphttp

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/otp"
)

type sendWithLocalesService interface {
	SendWithLocales(context.Context, otp.SendRequest, []string) (otp.SendResult, error)
}

// The original Service retains all Send authority. This private startup
// selection adds no public config field, request authority or execution context.
type sendDeliverySelection struct {
	otp.Service
	native    sendWithLocalesService
	supported []i18n.Locale
}

// SelectEmailSigninSendDeliveryLocales opts an email-signin Send configuration
// into request-selected native delivery language. Service must implement
// SendWithLocales(context.Context, otp.SendRequest, []string). Supported must
// exactly describe its configured, ordered delivery locales: one to eight
// distinct canonical tags, each at most 35 bytes. Selection copies that list;
// the original concurrency-safe native owner is borrowed, never invoked here.
//
// Pass the returned config to any existing email-signin Send handler or feature
// constructor, including error-localized constructors. Other constructors and
// the original config retain legacy Send behavior. Calling the returned
// config's Service.Send directly also retains legacy behavior. Re-selection
// replaces only this opt-in policy, not the underlying native owner.
//
// One bounded Accept-Language field may select one supported locale, using the
// i18n matcher, including positive wildcard ordering. Missing, unsupported,
// malformed, duplicate, overbound or all-excluded hints leave legacy Send
// unchanged. No configured fallback is passed as an explicit selection. Native
// authentication, admission, CAPTCHA, issuance, suppression and replay remain
// authoritative; a selected native failure is never retried using a fallback.
// This changes no public error text, response, cookie or stored preference.
func SelectEmailSigninSendDeliveryLocales(c EmailSigninSendConfig, supported []string) (EmailSigninSendConfig, error) {
	if nilOwner(c.Service) || len(supported) == 0 || len(supported) > 8 {
		return EmailSigninSendConfig{}, identityhttp.ErrInvalidInput
	}
	if selected, ok := c.Service.(*sendDeliverySelection); ok {
		c.Service = selected.Service
	}
	native, ok := c.Service.(sendWithLocalesService)
	if !ok {
		return EmailSigninSendConfig{}, identityhttp.ErrInvalidInput
	}
	locales := make([]i18n.Locale, len(supported))
	for i, locale := range supported {
		if len(locale) > 35 {
			return EmailSigninSendConfig{}, identityhttp.ErrInvalidInput
		}
		locales[i] = i18n.Locale(locale)
	}
	if _, _, err := (i18n.DefaultMatcher{}).MatchRequested(i18n.MatchInput{Supported: locales, Default: locales[0]}); err != nil {
		return EmailSigninSendConfig{}, identityhttp.ErrInvalidInput
	}
	c.Service = &sendDeliverySelection{Service: c.Service, native: native, supported: locales}
	return c, nil
}

func (s *sendDeliverySelection) selectLocales(header http.Header) []string {
	values := header.Values("Accept-Language")
	if len(values) != 1 || len(values[0]) > signinMaximumLanguageBytes {
		return nil
	}
	requested, err := i18n.ParseAcceptLanguage(values[0])
	if err != nil {
		return nil
	}
	locale, matched, err := (i18n.DefaultMatcher{}).MatchRequested(i18n.MatchInput{Requested: requested, Supported: s.supported, Default: s.supported[0]})
	if err != nil || !matched {
		return nil
	}
	return []string{string(locale)}
}

// Preserve runtime-owner redaction through the private composition wrapper.
func (*sendDeliverySelection) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "otphttp.sendDeliverySelection(redacted)")
}

func (*sendDeliverySelection) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (*sendDeliverySelection) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (*sendDeliverySelection) LogValue() slog.Value {
	return slog.StringValue("otphttp.sendDeliverySelection(redacted)")
}
