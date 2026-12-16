package passwordhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
)

// VerificationLocalizationConfig selects additive public bearer verification
// error text. DefaultLocale must be canonical, with parameter-free messages under
// identity.password.verify.<code> for invalid_request, not_found,
// method_not_allowed, misdirected_request, denied, rate_limited and unavailable.
// Other locales may omit messages and fall back. Construction freezes catalogs.
// Only one bounded Accept-Language header participates; no session, password,
// proof or cookie data selects the locale. Success and shared-router denials
// retain their original presentation.
type VerificationLocalizationConfig struct {
	Catalogs      []i18n.Catalog
	DefaultLocale string
}

// Format prevents logging caller-owned catalogs.
func (VerificationLocalizationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordhttp.VerificationLocalizationConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime catalog export.
func (VerificationLocalizationConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime catalog export.
func (VerificationLocalizationConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

const (
	verificationMaximumResponseBytes = 16384
	verificationMaximumLanguageBytes = 4096
)

var verificationPublicErrorCodes = []string{"invalid_request", "not_found", "method_not_allowed", "misdirected_request", "denied", "rate_limited", "unavailable"}

// Only the existing public classification enters i18n; the original diagnostic
// and native observations remain owned by the verification pipeline.
type verificationPublicError string

func (e verificationPublicError) Error() string { return string(e) }

func (e verificationPublicError) ErrorIdentity() i18n.ErrorIdentity {
	return i18n.ErrorIdentity("identity.password.verify." + string(e))
}

func (verificationPublicError) SafeParameters() []i18n.SafeParameter { return nil }

type verificationLocalization struct {
	resolver      *i18n.DefaultResolver
	defaultLocale string
}

func newVerificationLocalization(config VerificationLocalizationConfig) (*verificationLocalization, error) {
	locale, err := i18n.CanonicalLocale(config.DefaultLocale)
	if err != nil || string(locale) != config.DefaultLocale {
		return nil, identityhttp.ErrInvalidInput
	}
	registry := i18n.NewErrorRegistry()
	for _, code := range verificationPublicErrorCodes {
		id := verificationPublicError(code).ErrorIdentity()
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
	return &verificationLocalization{resolver: resolver, defaultLocale: string(locale)}, nil
}

func (l *verificationLocalization) writeError(w http.ResponseWriter, r *http.Request, status int, out VerificationResponse) {
	if l == nil || r == nil || out.Error == "" {
		writeVerificationResponse(w, status, out)
		return
	}
	w.Header().Add("Vary", "Accept-Language")
	input := i18n.ResolveInput{Error: verificationPublicError(out.Error), Default: l.defaultLocale}
	if values := r.Header.Values("Accept-Language"); len(values) == 1 && len(values[0]) <= verificationMaximumLanguageBytes {
		input.AcceptLanguage = values[0]
	}
	localized, err := l.resolver.Resolve(r.Context(), input)
	if _, invalidLocale := errors.AsType[i18n.InvalidLocaleError](err); invalidLocale {
		input.AcceptLanguage = ""
		localized, err = l.resolver.Resolve(r.Context(), input)
	}
	if err != nil || localized.Message == "" {
		writeVerificationResponse(w, status, out)
		return
	}
	// Like changeLocalization, bound the complete escaped JSON before writing;
	// the detached typed envelope preserves original command and outcome fields.
	data, err := json.Marshal(struct {
		VerificationResponse
		Message string `json:"message"`
	}{VerificationResponse: out, Message: localized.Message})
	if err != nil || len(data)+1 > verificationMaximumResponseBytes {
		writeVerificationResponse(w, status, out)
		return
	}
	w.Header().Set("Content-Language", localized.Locale)
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}
