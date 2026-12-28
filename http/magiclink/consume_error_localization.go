package magiclinkhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
)

// ConsumeLocalizationConfig selects localized public consumption errors only.
// DefaultLocale must be canonical, with parameter-free messages for every public
// code under identity.magic-link.consume.<code>. Other locales may omit messages
// and fall back. Only a bounded Accept-Language header selects the translation;
// unauthenticated account details and cookies do not select a language.
// Construction copies catalogs into an immutable concurrent-safe resolver.
type ConsumeLocalizationConfig struct {
	Catalogs      []i18n.Catalog
	DefaultLocale string
}

// Format prevents implicit catalog disclosure.
func (ConsumeLocalizationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("magiclinkhttp.ConsumeLocalizationConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime catalog export.
func (ConsumeLocalizationConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit textual catalog export.
func (ConsumeLocalizationConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// LogValue emits only a fixed redacted marker.
func (ConsumeLocalizationConfig) LogValue() slog.Value {
	return slog.StringValue("magiclinkhttp.ConsumeLocalizationConfig(redacted)")
}

const (
	consumeMaximumResponseBytes = 16384
	consumeMaximumLanguageBytes = 4096
)

var consumePublicErrorCodes = []string{
	"invalid_request", "origin_denied", "https_required", "not_found",
	"method_not_allowed", "misdirected_request", "rate_limited", "denied",
	"unavailable", "conflict", "in_progress", "replay", "superseded", "expired",
	"unknown",
}

// The final public classification alone enters translation. Native errors,
// identifiers, proof and challenge details never become message parameters.
type consumePublicError string

func (e consumePublicError) Error() string { return string(e) }

func (e consumePublicError) ErrorIdentity() i18n.ErrorIdentity {
	return i18n.ErrorIdentity("identity.magic-link.consume." + string(e))
}

func (consumePublicError) SafeParameters() []i18n.SafeParameter { return nil }

type consumeLocalization struct {
	resolver      *i18n.DefaultResolver
	defaultLocale string
}

func newConsumeLocalization(config *ConsumeLocalizationConfig) (*consumeLocalization, error) {
	if config == nil {
		return nil, nil
	}
	locale, err := i18n.CanonicalLocale(config.DefaultLocale)
	if err != nil || string(locale) != config.DefaultLocale {
		return nil, identityhttp.ErrInvalidInput
	}
	registry := i18n.NewErrorRegistry()
	for _, code := range consumePublicErrorCodes {
		id := consumePublicError(code).ErrorIdentity()
		if err := registry.Register(id, i18n.MessageID(id), i18n.ParameterSchema{}); err != nil {
			return nil, identityhttp.ErrInvalidInput
		}
	}
	// Retain existing deployment catalogs and parameter-free denial text; only
	// the machine classification distinguishes authenticated policy refusals.
	for _, code := range []string{"signup_disabled", "risk_denied"} {
		if err := registry.Register(consumePublicError(code).ErrorIdentity(), i18n.MessageID(consumePublicError("denied").ErrorIdentity()), i18n.ParameterSchema{}); err != nil {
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
	return &consumeLocalization{resolver: resolver, defaultLocale: string(locale)}, nil
}

func (l *consumeLocalization) writeError(w http.ResponseWriter, r *http.Request, status int, out ConsumeResponse) {
	writeOriginal := func() {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(out)
	}
	if l == nil || r == nil || out.Error == "" {
		writeOriginal()
		return
	}
	w.Header().Add("Vary", "Accept-Language")
	input := i18n.ResolveInput{Error: consumePublicError(out.Error), Default: l.defaultLocale}
	if values := r.Header.Values("Accept-Language"); len(values) == 1 && len(values[0]) <= consumeMaximumLanguageBytes {
		input.AcceptLanguage = values[0]
	}
	localized, err := l.resolver.Resolve(r.Context(), input)
	var invalidLocale i18n.InvalidLocaleError
	if errors.As(err, &invalidLocale) {
		input.AcceptLanguage = ""
		localized, err = l.resolver.Resolve(r.Context(), input)
	}
	if err != nil || localized.Message == "" {
		writeOriginal()
		return
	}
	data, err := json.Marshal(struct {
		ConsumeResponse
		Message string `json:"message"`
	}{ConsumeResponse: out, Message: localized.Message})
	if err != nil || len(data)+1 > consumeMaximumResponseBytes {
		writeOriginal()
		return
	}
	w.Header().Set("Content-Language", localized.Locale)
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}
