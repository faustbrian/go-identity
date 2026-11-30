package passwordhttp

import (
	"errors"
	"net/http"
	"slices"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
)

// SignupDeliveryLocaleConfig selects request-driven verification email
// template ordering. Configure the same supported, canonical locales as the
// native signup delivery owner. DefaultLocale must occur in that set.
type SignupDeliveryLocaleConfig struct {
	SupportedLocales []string
	DefaultLocale    string
}

type signupDeliveryLocaleSelector struct {
	supported     []i18n.Locale
	defaultLocale i18n.Locale
}

func newSignupDeliveryLocaleSelector(c SignupDeliveryLocaleConfig) (*signupDeliveryLocaleSelector, error) {
	if len(c.SupportedLocales) == 0 || len(c.SupportedLocales) > 8 {
		return nil, identityhttp.ErrInvalidInput
	}
	out := &signupDeliveryLocaleSelector{supported: make([]i18n.Locale, len(c.SupportedLocales)), defaultLocale: i18n.Locale(c.DefaultLocale)}
	for i, locale := range c.SupportedLocales {
		if len(locale) > 35 {
			return nil, identityhttp.ErrInvalidInput
		}
		out.supported[i] = i18n.Locale(locale)
	}
	if _, err := (i18n.DefaultMatcher{}).Match(i18n.MatchInput{Supported: out.supported, Default: out.defaultLocale}); err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	return out, nil
}

func (s *signupDeliveryLocaleSelector) selectLocales(header http.Header) ([]string, error) {
	if s == nil {
		return nil, nil
	}
	var requested []string
	if values := header.Values("Accept-Language"); len(values) == 1 && len(values[0]) <= signupMaximumLanguageBytes {
		// Malformed input has the same default behavior as a missing header.
		requested, _ = i18n.ParseAcceptLanguage(values[0])
	}
	matcher := i18n.DefaultMatcher{}
	input := i18n.MatchInput{Requested: requested, Supported: slices.Clone(s.supported), Default: s.defaultLocale}
	out := make([]string, 0, len(input.Supported))
	for len(input.Supported) != 0 {
		locale, err := matcher.Match(input)
		var invalid i18n.InvalidLocaleError
		if len(out) == 0 && len(input.Requested) != 0 && errors.As(err, &invalid) {
			// The matcher additionally rejects duplicate equivalent ranges.
			input.Requested = nil
			locale, err = matcher.Match(input)
		}
		var exhausted i18n.NoAcceptableLocaleError
		if len(out) != 0 && errors.As(err, &exhausted) {
			break // Do not restore a fallback the request explicitly excluded.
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
