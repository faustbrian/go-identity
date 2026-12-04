package magiclinkhttp

import (
	"errors"
	"net/http"
	"slices"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
)

const maximumDeliveryLanguageBytes = 4096

// RequestDeliveryLocaleConfig opts in to Accept-Language for email rendering
// only. SupportedLocales contains up to eight canonical tags accepted by the
// native delivery owner; DefaultLocale must be one of them.
type RequestDeliveryLocaleConfig struct {
	SupportedLocales []string
	DefaultLocale    string
}

type requestDeliveryLocaleSelector struct {
	supported []i18n.Locale
	fallback  i18n.Locale
}

func newRequestDeliveryLocaleSelector(c *RequestDeliveryLocaleConfig) (*requestDeliveryLocaleSelector, error) {
	if c == nil {
		return nil, nil
	}
	if len(c.SupportedLocales) == 0 || len(c.SupportedLocales) > 8 {
		return nil, identityhttp.ErrInvalidInput
	}
	s := &requestDeliveryLocaleSelector{supported: make([]i18n.Locale, 0, len(c.SupportedLocales)), fallback: i18n.Locale(c.DefaultLocale)}
	for _, locale := range c.SupportedLocales {
		if len(locale) > 35 {
			return nil, identityhttp.ErrInvalidInput
		}
		s.supported = append(s.supported, i18n.Locale(locale))
	}
	if _, err := (i18n.DefaultMatcher{}).Match(i18n.MatchInput{Supported: s.supported, Default: s.fallback}); err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	return s, nil
}

func (s *requestDeliveryLocaleSelector) selectLocales(header http.Header) ([]string, error) {
	if s == nil {
		return nil, nil
	}
	var requested []string
	if values := header.Values("Accept-Language"); len(values) == 1 && len(values[0]) <= maximumDeliveryLanguageBytes {
		// Match the password delivery policy: malformed hints are equivalent to
		// absence, and only supported tags can enter the rendering contract.
		requested, _ = i18n.ParseAcceptLanguage(values[0])
	}
	matcher := i18n.DefaultMatcher{}
	input := i18n.MatchInput{Requested: requested, Supported: slices.Clone(s.supported), Default: s.fallback}
	chain := make([]string, 0, len(input.Supported))
	for len(input.Supported) != 0 {
		locale, err := matcher.Match(input)
		if _, invalid := errors.AsType[i18n.InvalidLocaleError](err); len(chain) == 0 && len(input.Requested) != 0 && invalid {
			input.Requested = nil // Duplicate equivalent ranges are malformed, too.
			locale, err = matcher.Match(input)
		}
		if _, exhausted := errors.AsType[i18n.NoAcceptableLocaleError](err); len(chain) != 0 && exhausted {
			break // Do not restore an explicitly excluded fallback.
		}
		if err != nil {
			return nil, identityhttp.ErrInvalidInput
		}
		chain = append(chain, string(locale))
		i := slices.Index(input.Supported, locale)
		input.Supported = slices.Delete(input.Supported, i, i+1)
		if locale == input.Default && len(input.Supported) != 0 {
			input.Default = input.Supported[0]
		}
	}
	return chain, nil
}
