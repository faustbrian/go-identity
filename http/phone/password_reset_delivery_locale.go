package phonehttp

import (
	"errors"
	"net/http"
	"slices"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
)

// PasswordResetDeliveryLocaleConfig selects delivery template ordering for
// both phone reset SMS messages. Use the same supported canonical locales and
// default as the native reset owner. The request handler copies the set.
type PasswordResetDeliveryLocaleConfig struct {
	SupportedLocales []string
	DefaultLocale    string
}

const passwordResetMaximumLanguageBytes = 4096

type passwordResetDeliveryLocaleSelector struct {
	supported []i18n.Locale
	fallback  i18n.Locale
}

func newPasswordResetDeliveryLocaleSelector(c PasswordResetDeliveryLocaleConfig) (*passwordResetDeliveryLocaleSelector, error) {
	if len(c.SupportedLocales) == 0 || len(c.SupportedLocales) > 8 {
		return nil, identityhttp.ErrInvalidInput
	}
	s := &passwordResetDeliveryLocaleSelector{supported: make([]i18n.Locale, 0, len(c.SupportedLocales)), fallback: i18n.Locale(c.DefaultLocale)}
	for _, value := range c.SupportedLocales {
		if len(value) > 35 {
			return nil, identityhttp.ErrInvalidInput
		}
		canonical, err := i18n.CanonicalLocale(value)
		if err != nil || string(canonical) != value || slices.Contains(s.supported, canonical) {
			return nil, identityhttp.ErrInvalidInput
		}
		s.supported = append(s.supported, canonical)
	}
	if !slices.Contains(s.supported, s.fallback) {
		return nil, identityhttp.ErrInvalidInput
	}
	return s, nil
}

func (s *passwordResetDeliveryLocaleSelector) selectLocales(header http.Header) ([]string, error) {
	if s == nil {
		return nil, nil
	}
	var requested []string
	if values := header.Values("Accept-Language"); len(values) == 1 && len(values[0]) <= passwordResetMaximumLanguageBytes {
		// Malformed hints use the same configured order as an absent header.
		requested, _ = i18n.ParseAcceptLanguage(values[0])
	}
	input := i18n.MatchInput{Requested: requested, Supported: slices.Clone(s.supported), Default: s.fallback}
	matcher := i18n.DefaultMatcher{}
	var out []string
	for len(input.Supported) != 0 {
		locale, err := matcher.Match(input)
		var invalid i18n.InvalidLocaleError
		if len(out) == 0 && len(input.Requested) != 0 && errors.As(err, &invalid) {
			input.Requested = nil
			locale, err = matcher.Match(input)
		}
		var exhausted i18n.NoAcceptableLocaleError
		if len(out) != 0 && errors.As(err, &exhausted) {
			break // A fallback explicitly excluded by the request must stay out.
		}
		if err != nil {
			return nil, identityhttp.ErrInvalidInput
		}
		out = append(out, string(locale))
		i := slices.Index(input.Supported, locale)
		input.Supported = slices.Delete(input.Supported, i, i+1)
		if locale == input.Default && len(input.Supported) != 0 {
			input.Default = input.Supported[0]
		}
	}
	return out, nil
}
