package passwordhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
)

// ResetRequestLocalizationConfig selects additive public reset-request error
// text, independently of email template selection. DefaultLocale must be canonical
// and its catalog must supply parameter-free messages for every
// identity.password.reset-request.<code>. Other locales may omit messages and
// fall back. Construction freezes catalogs; only one bounded Accept-Language
// header participates, never cookies, accounts or native recipient selection.
type ResetRequestLocalizationConfig struct {
	Catalogs      []i18n.Catalog
	DefaultLocale string
}

// Format prevents logging caller-owned catalogs.
func (ResetRequestLocalizationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordhttp.ResetRequestLocalizationConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime catalog export.
func (ResetRequestLocalizationConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime catalog export.
func (ResetRequestLocalizationConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

const (
	resetRequestMaximumResponseBytes = 16384
	resetRequestMaximumLanguageBytes = 4096
)

var resetRequestPublicErrorCodes = []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request",
	"rate_limited", "rate_limiter_unavailable", "denied", "unavailable", "conflict", "in_progress"}

// resetRequestPublicError follows the reset-complete classification boundary:
// only the final public code participates, not private native errors or custody.
type resetRequestPublicError string

func (e resetRequestPublicError) Error() string { return string(e) }

func (e resetRequestPublicError) ErrorIdentity() i18n.ErrorIdentity {
	return i18n.ErrorIdentity("identity.password.reset-request." + string(e))
}

func (resetRequestPublicError) SafeParameters() []i18n.SafeParameter { return nil }

type resetRequestLocalization struct {
	resolver      *i18n.DefaultResolver
	defaultLocale string
}

func newResetRequestLocalization(config ResetRequestLocalizationConfig) (*resetRequestLocalization, error) {
	locale, err := i18n.CanonicalLocale(config.DefaultLocale)
	if err != nil || string(locale) != config.DefaultLocale {
		return nil, identityhttp.ErrInvalidInput
	}
	registry := i18n.NewErrorRegistry()
	for _, code := range resetRequestPublicErrorCodes {
		id := resetRequestPublicError(code).ErrorIdentity()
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
	return &resetRequestLocalization{resolver: resolver, defaultLocale: string(locale)}, nil
}

func (l *resetRequestLocalization) writeError(w http.ResponseWriter, r *http.Request, status int, out ResetRequestResponse) {
	if l == nil || r == nil || out.Error == "" {
		writeResetRequestResponse(w, status, out)
		return
	}
	w.Header().Add("Vary", "Accept-Language")
	input := i18n.ResolveInput{Error: resetRequestPublicError(out.Error), Default: l.defaultLocale}
	if values := r.Header.Values("Accept-Language"); len(values) == 1 && len(values[0]) <= resetRequestMaximumLanguageBytes {
		input.AcceptLanguage = values[0]
	}
	localized, err := l.resolver.Resolve(r.Context(), input)
	var invalidLocale i18n.InvalidLocaleError
	if errors.As(err, &invalidLocale) {
		input.AcceptLanguage = ""
		localized, err = l.resolver.Resolve(r.Context(), input)
	}
	if err != nil || localized.Message == "" {
		writeResetRequestResponse(w, status, out)
		return
	}
	data, err := json.Marshal(struct {
		ResetRequestResponse
		Message string `json:"message"`
	}{ResetRequestResponse: out, Message: localized.Message})
	if err != nil || len(data)+1 > resetRequestMaximumResponseBytes {
		writeResetRequestResponse(w, status, out)
		return
	}
	w.Header().Set("Content-Language", localized.Locale)
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func writeResetRequestResponse(w http.ResponseWriter, status int, out ResetRequestResponse) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}
