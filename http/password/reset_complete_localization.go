package passwordhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
)

// ResetCompleteLocalizationConfig selects additive public password-reset
// completion error text. DefaultLocale must be canonical and its catalog must
// supply parameter-free messages for every identity.password.reset-complete.<code>.
// Other locales may omit messages and fall back. Construction freezes catalogs;
// only one bounded Accept-Language header participates, never cookies or accounts.
type ResetCompleteLocalizationConfig struct {
	Catalogs      []i18n.Catalog
	DefaultLocale string
}

// Format prevents logging caller-owned catalogs.
func (ResetCompleteLocalizationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordhttp.ResetCompleteLocalizationConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime catalog export.
func (ResetCompleteLocalizationConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime catalog export.
func (ResetCompleteLocalizationConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

const (
	resetCompleteMaximumResponseBytes = 16384
	resetCompleteMaximumLanguageBytes = 4096
)

var resetCompletePublicErrorCodes = []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request",
	"rate_limited", "rate_limiter_unavailable", "denied", "unavailable", "conflict", "in_progress"}

// resetCompletePublicError passes only the final public classification to i18n;
// original proof, command metadata and private native errors never participate.
type resetCompletePublicError string

func (e resetCompletePublicError) Error() string { return string(e) }

func (e resetCompletePublicError) ErrorIdentity() i18n.ErrorIdentity {
	return i18n.ErrorIdentity("identity.password.reset-complete." + string(e))
}

func (resetCompletePublicError) SafeParameters() []i18n.SafeParameter { return nil }

type resetCompleteLocalization struct {
	resolver      *i18n.DefaultResolver
	defaultLocale string
}

func newResetCompleteLocalization(config ResetCompleteLocalizationConfig) (*resetCompleteLocalization, error) {
	locale, err := i18n.CanonicalLocale(config.DefaultLocale)
	if err != nil || string(locale) != config.DefaultLocale {
		return nil, identityhttp.ErrInvalidInput
	}
	registry := i18n.NewErrorRegistry()
	for _, code := range resetCompletePublicErrorCodes {
		id := resetCompletePublicError(code).ErrorIdentity()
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
	return &resetCompleteLocalization{resolver: resolver, defaultLocale: string(locale)}, nil
}

func (l *resetCompleteLocalization) writeError(w http.ResponseWriter, r *http.Request, status int, out ResetCompleteResponse) {
	if l == nil || r == nil || out.Error == "" {
		writeResetCompleteResponse(w, status, out)
		return
	}
	w.Header().Add("Vary", "Accept-Language")
	input := i18n.ResolveInput{Error: resetCompletePublicError(out.Error), Default: l.defaultLocale}
	if values := r.Header.Values("Accept-Language"); len(values) == 1 && len(values[0]) <= resetCompleteMaximumLanguageBytes {
		input.AcceptLanguage = values[0]
	}
	localized, err := l.resolver.Resolve(r.Context(), input)
	var invalidLocale i18n.InvalidLocaleError
	if errors.As(err, &invalidLocale) {
		input.AcceptLanguage = ""
		localized, err = l.resolver.Resolve(r.Context(), input)
	}
	if err != nil || localized.Message == "" {
		writeResetCompleteResponse(w, status, out)
		return
	}
	data, err := json.Marshal(struct {
		ResetCompleteResponse
		Message string `json:"message"`
	}{ResetCompleteResponse: out, Message: localized.Message})
	if err != nil || len(data)+1 > resetCompleteMaximumResponseBytes {
		writeResetCompleteResponse(w, status, out)
		return
	}
	w.Header().Set("Content-Language", localized.Locale)
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func writeResetCompleteResponse(w http.ResponseWriter, status int, out ResetCompleteResponse) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}
