package magiclinkhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
)

// RequestLocalizationConfig selects additive public Request error text.
// DefaultLocale must be canonical, with parameter-free messages under
// identity.magic-link.request.<code> for invalid_request, origin_denied,
// https_required, not_found, method_not_allowed, misdirected_request,
// rate_limited, denied, unavailable, conflict and in_progress. Other locales
// may omit messages and fall back. Construction freezes catalogs. Only one
// bounded Accept-Language header participates; no recipient, cookie or native
// diagnostic data selects the locale or enters the messages. This does not
// select email templates, consuming-link behavior or new native capabilities.
type RequestLocalizationConfig struct {
	Catalogs      []i18n.Catalog
	DefaultLocale string
}

// Format prevents logging caller-owned catalogs.
func (RequestLocalizationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("magiclinkhttp.RequestLocalizationConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime catalog export.
func (RequestLocalizationConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime catalog export.
func (RequestLocalizationConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

const (
	requestMaximumLanguageBytes = 4096
	requestMaximumResponseBytes = 16384
)

var requestPublicErrorCodes = []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "denied", "unavailable", "conflict", "in_progress", "unknown"}

// Only the already-public classification enters i18n. Native errors and original
// command, browser and recipient custody never become interpolation inputs.
type requestPublicError string

func (e requestPublicError) Error() string { return string(e) }

func (e requestPublicError) ErrorIdentity() i18n.ErrorIdentity {
	return i18n.ErrorIdentity("identity.magic-link.request." + string(e))
}

func (requestPublicError) SafeParameters() []i18n.SafeParameter { return nil }

type requestLocalization struct {
	resolver      *i18n.DefaultResolver
	defaultLocale string
}

func newRequestLocalization(config RequestLocalizationConfig) (*requestLocalization, error) {
	locale, err := i18n.CanonicalLocale(config.DefaultLocale)
	if err != nil || string(locale) != config.DefaultLocale {
		return nil, identityhttp.ErrInvalidInput
	}
	registry := i18n.NewErrorRegistry()
	for _, code := range requestPublicErrorCodes {
		id := requestPublicError(code).ErrorIdentity()
		if err := registry.Register(id, i18n.MessageID(id), i18n.ParameterSchema{}); err != nil {
			return nil, identityhttp.ErrInvalidInput
		}
	}
	// This deployment-policy refusal reuses the established parameter-free
	// denial text so existing configured catalogs remain valid and unchanged.
	// The selected CAPTCHA wire's rejection reuses the same denial text, so a
	// CAPTCHA selection needs no catalog change and is never left unlocalized.
	for _, code := range []string{"signup_disabled", "captcha_rejected"} {
		if err := registry.Register(requestPublicError(code).ErrorIdentity(), i18n.MessageID(requestPublicError("denied").ErrorIdentity()), i18n.ParameterSchema{}); err != nil {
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
	return &requestLocalization{resolver: resolver, defaultLocale: string(locale)}, nil
}

// writeError leaves the existing machine envelope to its owner if rendering
// cannot safely complete. As in the email-OTP Send profile, malformed/duplicate
// headers default, but cancellation and explicit language exclusions do not.
func (l *requestLocalization) writeError(w http.ResponseWriter, r *http.Request, status int, out RequestResponse) bool {
	if l == nil || r == nil || out.Error == "" {
		return false
	}
	w.Header().Add("Vary", "Accept-Language")
	input := i18n.ResolveInput{Error: requestPublicError(out.Error), Default: l.defaultLocale}
	if values := r.Header.Values("Accept-Language"); len(values) == 1 && len(values[0]) <= requestMaximumLanguageBytes {
		input.AcceptLanguage = values[0]
	}
	localized, err := l.resolver.Resolve(r.Context(), input)
	var invalidLocale i18n.InvalidLocaleError
	if errors.As(err, &invalidLocale) {
		input.AcceptLanguage = ""
		localized, err = l.resolver.Resolve(r.Context(), input)
	}
	if err != nil || localized.Message == "" {
		return false
	}
	data, err := json.Marshal(struct {
		RequestResponse
		Message string `json:"message"`
	}{RequestResponse: out, Message: localized.Message})
	// Match the existing canonical Request operation's serialized response bound;
	// check escaped JSON, not the pre-escaping message length.
	if err != nil || len(data)+1 > requestMaximumResponseBytes {
		return false
	}
	w.Header().Set("Content-Language", localized.Locale)
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
	return true
}
