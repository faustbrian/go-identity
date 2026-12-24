package otphttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
)

// SendLocalizationConfig selects additive public email-signin Send error text.
// Catalogs must supply parameter-free identity.otp.send.<code> messages for
// every public Send error code in DefaultLocale, including
// identity.otp.send.captcha_rejected when the Send configuration selects Captcha. Other locales may omit
// messages and fall back. Only bounded Accept-Language selects a locale;
// destination, unauthenticated preferences and cookies never participate.
// Construction freezes catalogs and owns no workflow or delivery state.
type SendLocalizationConfig struct {
	Catalogs      []i18n.Catalog
	DefaultLocale string
}

// Format prevents implicit traversal of caller-owned catalogs.
func (SendLocalizationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otphttp.SendLocalizationConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime catalog export.
func (SendLocalizationConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime catalog export.
func (SendLocalizationConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

var sendPublicErrorCodes = []string{"invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "conflict", "in_progress", "rejected", "denied"}

// Only the already-public classification enters the registry. Native errors,
// destination, flow and command custody never become interpolation inputs.
type sendPublicError string

func (e sendPublicError) Error() string { return string(e) }

func (e sendPublicError) ErrorIdentity() i18n.ErrorIdentity {
	return i18n.ErrorIdentity("identity.otp.send." + string(e))
}

func (sendPublicError) SafeParameters() []i18n.SafeParameter { return nil }

type sendLocalization struct {
	resolver      *i18n.DefaultResolver
	defaultLocale string
}

// captcha adds the selected CAPTCHA wire's definite refusal code.
func newSendLocalization(config SendLocalizationConfig, captcha bool) (*sendLocalization, error) {
	locale, err := i18n.CanonicalLocale(config.DefaultLocale)
	if err != nil || string(locale) != config.DefaultLocale {
		return nil, identityhttp.ErrInvalidInput
	}
	registry := i18n.NewErrorRegistry()
	codes := sendPublicErrorCodes
	if captcha {
		codes = append(slices.Clone(codes), "captcha_rejected")
	}
	for _, code := range codes {
		id := sendPublicError(code).ErrorIdentity()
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
	return &sendLocalization{resolver: resolver, defaultLocale: string(locale)}, nil
}

// writeError returns false without writing a body when the existing machine
// envelope must be retained. This follows the consuming-signin locale policy:
// malformed/duplicate headers default, exclusions and cancellation do not.
func (l *sendLocalization) writeError(w http.ResponseWriter, r *http.Request, attempt *sendAttempt, status int, code string) bool {
	if r == nil {
		return false
	}
	w.Header().Add("Vary", "Accept-Language")
	input := i18n.ResolveInput{Error: sendPublicError(code), Default: l.defaultLocale}
	if values := r.Header.Values("Accept-Language"); len(values) == 1 && len(values[0]) <= signinMaximumLanguageBytes {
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
		SendResponse
		Message string `json:"message"`
	}{SendResponse: attempt.out, Message: localized.Message})
	if err != nil || len(data)+1 > signinMaximumResponseBytes {
		return false
	}
	w.Header().Set("Content-Language", localized.Locale)
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
	return true
}

// NewEmailSigninSendHandlerWithLocalization selects only additive public Send
// error messages and Content-Language. Success, status, machine code, native
// commitment and enumeration protection retain their original semantics.
// Existing constructors remain unlocalized. No native template is selected.
func NewEmailSigninSendHandlerWithLocalization(c EmailSigninSendConfig, config SendLocalizationConfig) (http.Handler, error) {
	return NewEmailSigninSendHandlerWithLocalizationAndMiddleware(c, config, nil)
}

// NewEmailSigninSendHandlerWithLocalizationAndMiddleware retains the real typed
// Send phases and response guard through later router middleware rebinding.
func NewEmailSigninSendHandlerWithLocalizationAndMiddleware(c EmailSigninSendConfig, config SendLocalizationConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	localization, err := newSendLocalization(config, c.Captcha != nil)
	if err != nil {
		return nil, err
	}
	return newSigninSendHandlerSelected(c, middleware, nil, localization)
}

// NewEmailSigninSendFeatureWithLocalization selects email-signin Send with
// localized public errors and matching optional wire metadata. It does not
// select consuming signin, recovery, phone or native delivery-template locale.
// Shared-router plaintext denials remain unchanged. Owners are validated
// without native IO; omission exposes no Send route or localization metadata.
func NewEmailSigninSendFeatureWithLocalization(c EmailSigninSendConfig, config SendLocalizationConfig) (identityhttp.Feature, error) {
	return NewEmailSigninSendFeatureWithLocalizationAndMiddleware(c, config, nil)
}

// NewEmailSigninSendFeatureWithLocalizationAndMiddleware retains original Send
// admission, detached attempt metadata and credential-free response custody.
func NewEmailSigninSendFeatureWithLocalizationAndMiddleware(c EmailSigninSendConfig, config SendLocalizationConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	localization, err := newSendLocalization(config, c.Captcha != nil)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newEmailSigninSendFeature(c, middleware, localization)
}
