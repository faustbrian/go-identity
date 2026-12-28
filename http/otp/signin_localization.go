package otphttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/i18n"
)

// SigninLocalizationConfig selects additive public OTP-signin error text.
// Catalogs must provide parameter-free identity.otp.signin.<code> messages for
// every existing public error code in DefaultLocale. Other locales may omit
// messages and fall back. Only bounded Accept-Language participates; no cookie,
// destination or unauthenticated account selects a locale. Catalogs are frozen
// during construction; this configuration owns no workflow or delivery state.
type SigninLocalizationConfig struct {
	Catalogs      []i18n.Catalog
	DefaultLocale string
}

// Format prevents implicit traversal of caller-owned catalogs.
func (SigninLocalizationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otphttp.SigninLocalizationConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime catalog export.
func (SigninLocalizationConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime catalog export.
func (SigninLocalizationConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

const (
	signinMaximumResponseBytes = 16384
	signinMaximumLanguageBytes = 4096
)

var signinPublicErrorCodes = []string{"invalid_request", "denied", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "unknown", "in_progress"}

// Only the final public classification enters localization, never the native
// error, destination, code, flow or recovery fields.
type signinPublicError string

func (e signinPublicError) Error() string { return string(e) }

func (e signinPublicError) ErrorIdentity() i18n.ErrorIdentity {
	return i18n.ErrorIdentity("identity.otp.signin." + string(e))
}

func (signinPublicError) SafeParameters() []i18n.SafeParameter { return nil }

type signinLocalization struct {
	resolver      *i18n.DefaultResolver
	defaultLocale string
}

func newSigninLocalization(config SigninLocalizationConfig) (*signinLocalization, error) {
	locale, err := i18n.CanonicalLocale(config.DefaultLocale)
	if err != nil || string(locale) != config.DefaultLocale {
		return nil, identityhttp.ErrInvalidInput
	}
	registry := i18n.NewErrorRegistry()
	for _, code := range signinPublicErrorCodes {
		id := signinPublicError(code).ErrorIdentity()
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
	return &signinLocalization{resolver: resolver, defaultLocale: string(locale)}, nil
}

func (l *signinLocalization) writeError(w http.ResponseWriter, r *http.Request, attempt *signinAttempt, status int, code string) {
	if l == nil || r == nil || code == "" {
		signinResponse(w, attempt, status, code)
		return
	}
	attempt.out.Error = code
	w.Header().Add("Vary", "Accept-Language")
	input := i18n.ResolveInput{Error: signinPublicError(code), Default: l.defaultLocale}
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
		signinResponse(w, attempt, status, code)
		return
	}
	data, err := json.Marshal(struct {
		SigninResponse
		Message string `json:"message"`
	}{SigninResponse: attempt.out, Message: localized.Message})
	if err != nil || len(data)+1 > signinMaximumResponseBytes {
		signinResponse(w, attempt, status, code)
		return
	}
	w.Header().Set("Content-Language", localized.Locale)
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

// NewSigninFeatureWithLocalization selects only original-flow OTP signin with
// additive localized public errors. Successful credentials, machine codes,
// status and recovery retain their original semantics. Existing constructors
// remain unlocalized. Shared-router plaintext denials are not translated.
func NewSigninFeatureWithLocalization(c SigninConfig, config SigninLocalizationConfig) (identityhttp.Feature, error) {
	return NewSigninFeatureWithLocalizationAndMiddleware(c, config, nil)
}

// NewSigninFeatureWithLocalizationAndMiddleware preserves the real frozen
// native phases and guarded response through subsequent router rebinding.
func NewSigninFeatureWithLocalizationAndMiddleware(c SigninConfig, config SigninLocalizationConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	localization, err := newSigninLocalization(config)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newSigninFeature(c, middleware, localization)
}

// NewEmailSigninFeatureWithLocalization contributes the existing email Send,
// signin and historical recovery profile under one OTP owner. Only consuming
// signin receives localized public error text; Send and recovery are unchanged.
// All owners are borrowed and validated without native IO. No partial feature
// is returned, and omission exposes no routes or localization metadata.
func NewEmailSigninFeatureWithLocalization(send EmailSigninSendConfig, signin SigninConfig, recovery SigninRecoveryConfig, config SigninLocalizationConfig) (identityhttp.Feature, error) {
	return NewEmailSigninFeatureWithLocalizationAndMiddleware(send, signin, recovery, config, nil)
}

// NewEmailSigninFeatureWithLocalizationAndMiddleware retains each operation's
// distinct typed state, original admission and credential-response custody.
func NewEmailSigninFeatureWithLocalizationAndMiddleware(send EmailSigninSendConfig, signin SigninConfig, recovery SigninRecoveryConfig, config SigninLocalizationConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	start, err := NewEmailSigninSendFeatureWithMiddleware(send, middleware)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	finish, err := NewSigninFeatureWithLocalizationAndMiddleware(signin, config, middleware)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	history, err := NewSigninRecoveryFeatureWithMiddleware(recovery, middleware)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	operations := start.Operations()
	// As in the original combined profile, signin owns the shared flow scheme;
	// Send retains its distinct browser-device declaration and recovery refers
	// to original flow custody without redeclaring it.
	for i := range operations {
		kept := make([]identityhttp.WireComponent, 0, len(operations[i].Wire.SecuritySchemes))
		for _, scheme := range operations[i].Wire.SecuritySchemes {
			if scheme.Name != "IdentityOTPOriginalFlow" {
				kept = append(kept, scheme)
			}
		}
		operations[i].Wire.SecuritySchemes = kept
	}
	operations = append(operations, finish.Operations()...)
	recoveryOperations := history.Operations()
	for i := range recoveryOperations {
		recoveryOperations[i].Wire.SecuritySchemes = nil
	}
	operations = append(operations, recoveryOperations...)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/otp", Operations: operations})
}
