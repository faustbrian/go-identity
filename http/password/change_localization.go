package passwordhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
)

// ChangeLocalizationConfig selects additive public password-change error text.
// DefaultLocale must be canonical, with parameter-free messages under
// identity.password.change.<code> for invalid_request, origin_or_csrf_denied,
// not_found, method_not_allowed, misdirected_request, rate_limited, denied,
// unavailable, conflict and in_progress. Other locales may omit messages and
// fall back. Construction freezes catalogs. Only one bounded Accept-Language
// header participates; no cookie, proof or account data selects the locale.
type ChangeLocalizationConfig struct {
	Catalogs      []i18n.Catalog
	DefaultLocale string
}

// Format prevents logging caller-owned catalogs.
func (ChangeLocalizationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordhttp.ChangeLocalizationConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime catalog export.
func (ChangeLocalizationConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime catalog export.
func (ChangeLocalizationConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

const (
	changeMaximumResponseBytes = 16384
	changeMaximumLanguageBytes = 4096
)

var changePublicErrorCodes = []string{"invalid_request", "origin_or_csrf_denied", "not_found", "method_not_allowed", "misdirected_request",
	"rate_limited", "denied", "unavailable", "conflict", "in_progress"}

// changePublicError carries only the existing public classification. Private
// native errors, proof/password custody and recovery metadata never enter i18n.
type changePublicError string

func (e changePublicError) Error() string { return string(e) }

func (e changePublicError) ErrorIdentity() i18n.ErrorIdentity {
	return i18n.ErrorIdentity("identity.password.change." + string(e))
}

func (changePublicError) SafeParameters() []i18n.SafeParameter { return nil }

type changeLocalization struct {
	resolver      *i18n.DefaultResolver
	defaultLocale string
}

func newChangeLocalization(config ChangeLocalizationConfig) (*changeLocalization, error) {
	locale, err := i18n.CanonicalLocale(config.DefaultLocale)
	if err != nil || string(locale) != config.DefaultLocale {
		return nil, identityhttp.ErrInvalidInput
	}
	registry := i18n.NewErrorRegistry()
	for _, code := range changePublicErrorCodes {
		id := changePublicError(code).ErrorIdentity()
		if err := registry.Register(id, i18n.MessageID(id), i18n.ParameterSchema{}); err != nil {
			return nil, identityhttp.ErrInvalidInput
		}
	}
	catalogs, err := i18n.NewCatalogStore(config.Catalogs)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	resolver, err := i18n.NewConfiguredResolver(i18n.ResolverConfig{Registry: registry, Catalogs: catalogs, Fallbacks: []i18n.Locale{locale}})
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	return &changeLocalization{resolver: resolver, defaultLocale: string(locale)}, nil
}

func (l *changeLocalization) writeError(w http.ResponseWriter, r *http.Request, status int, out ChangeResponse) {
	if l == nil || r == nil || out.Error == "" {
		writeResponse(w, status, out)
		return
	}
	w.Header().Add("Vary", "Accept-Language")
	input := i18n.ResolveInput{Error: changePublicError(out.Error), Default: l.defaultLocale}
	if values := r.Header.Values("Accept-Language"); len(values) == 1 && len(values[0]) <= changeMaximumLanguageBytes {
		input.AcceptLanguage = values[0]
	}
	localized, err := l.resolver.Resolve(r.Context(), input)
	var invalidLocale i18n.InvalidLocaleError
	if errors.As(err, &invalidLocale) {
		input.AcceptLanguage = ""
		localized, err = l.resolver.Resolve(r.Context(), input)
	}
	if err != nil || localized.Message == "" {
		writeResponse(w, status, out)
		return
	}
	data, err := json.Marshal(out)
	if err != nil {
		writeResponse(w, status, out)
		return
	}
	// Retain ChangeResponse's closed recovery projection and exact integer
	// values. Embedding its Marshaler would suppress the additional message.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		writeResponse(w, status, out)
		return
	}
	message, err := json.Marshal(localized.Message)
	if err != nil {
		writeResponse(w, status, out)
		return
	}
	fields["message"] = message
	data, err = json.Marshal(fields)
	if err != nil || len(data)+1 > changeMaximumResponseBytes {
		writeResponse(w, status, out)
		return
	}
	w.Header().Set("Content-Language", localized.Locale)
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}
