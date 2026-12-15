package reference

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/session"
)

// EmailAddressStandaloneRateConfiguration selects canonical safe-rate policy
// only when no existing HTTP session/MFA-list safe limiter is selected. It grants
// no identity authority. Degraded must synchronously record each fallback within
// ctx; it must be concurrency-safe and launch no detached work.
type EmailAddressStandaloneRateConfiguration struct {
	Namespace            string
	EmergencyMaximumKeys int
	Degraded             func(context.Context, identityhttp.SafeRateEvent) error
}

// HTTPEmailAddressesConfiguration independently selects cookie get/list. Self
// reads are the default; administrative targets require explicit native auditing.
// Native Email.Addresses/session owners are required, not their HTTP routes.
// Existing safe HTTP routes share exactly one limiter/emergency budget. Leave
// StandaloneRate nil when one is already selected; otherwise supply it explicitly.
// Selecting neither operation or conflicting rate ownership fails construction.
type HTTPEmailAddressesConfiguration struct {
	Get, List bool
	// AdministrativeTargets advertises and accepts targetSubjectID only when
	// native required auditing is selected. It grants no authorization.
	AdministrativeTargets bool
	StandaloneRate        *EmailAddressStandaloneRateConfiguration
	// LocalizeGetDenial adds display text to the authenticated self GET's
	// native denial. Requires LocalePreferences and registration of the
	// parameter-free message in that configuration's fallback catalogs.
	LocalizeGetDenial bool
	// GetDenialLocaleHints also permits an explicit locale query and the
	// owned browser language cookie when localizing a self GET denial.
	GetDenialLocaleHints bool
}

type emailAddressesHTTPState struct {
	get, list, owned     bool
	administrative       bool
	localizeGetDenial    bool
	getDenialLocaleHints bool
	rate                 *identityhttp.SafeRateLimiter
	now                  func() time.Time
	timeout              time.Duration
	revision             authorization.Revision
}

func composeEmailAddressesHTTP(c StoreConfiguration, owner *emailState, sessions *sessionState, existing *sessionHTTPState, mfa *mfaListHTTPState, shared *httpRateState, locales *localePreferenceState) (*emailAddressesHTTPState, error) {
	if c.HTTPEmailAddresses == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_email_addresses"}
	p := *c.HTTPEmailAddresses
	if !p.Get && !p.List || c.Email == nil || c.Email.Addresses == nil || owner == nil || owner.addresses == nil || sessions == nil || sessions.reader == nil || c.Session == nil || c.Session.Native.Execution.Clock == nil || shared == nil || c.HTTPRate == nil {
		return nil, invalid
	}
	if p.AdministrativeTargets && !owner.addresses.AdministrativeQueriesConfigured() {
		return nil, invalid
	}
	if p.GetDenialLocaleHints && (!p.LocalizeGetDenial || locales == nil || locales.cookie == nil) {
		return nil, invalid
	}
	if p.LocalizeGetDenial {
		if !p.Get || p.AdministrativeTargets || !locales.hasPasswordStore() {
			return nil, invalid
		}
		display, err := locales.resolver.Resolve(context.Background(), i18n.ResolveInput{
			Error: emailAddressGetDenied{cause: identity.ForbiddenError{}}, Default: locales.defaultLocale,
		})
		if err != nil || display.MessageID != emailAddressGetDeniedMessage {
			return nil, invalid
		}
	}
	out := &emailAddressesHTTPState{get: p.Get, list: p.List, now: c.Session.Native.Execution.Clock.Now, timeout: c.Email.Addresses.Native.MaximumDuration, revision: authorization.Revision(c.Email.Addresses.Native.PolicyVersion)}
	out.administrative, out.localizeGetDenial = p.AdministrativeTargets, p.LocalizeGetDenial
	out.getDenialLocaleHints = p.GetDenialLocaleHints
	if existing != nil {
		out.rate = existing.rate
	} else if mfa != nil {
		out.rate = mfa.rate
	}
	if out.rate != nil {
		if p.StandaloneRate != nil {
			return nil, invalid
		}
		return out, nil
	}
	if p.StandaloneRate == nil {
		return nil, invalid
	}
	r := *p.StandaloneRate
	limiter, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: shared.backend, Namespace: r.Namespace, Now: out.now, Degraded: r.Degraded, MaximumDuration: c.HTTPRate.MaximumDuration, EmergencyMaximumKeys: r.EmergencyMaximumKeys})
	if err != nil {
		return nil, invalid
	}
	out.rate, out.owned = limiter, true
	return out, nil
}

func (s *Server) emailAddressHTTPConfig(network identityhttp.NetworkConfig, f FeatureSet) (*emailhttp.AddressQueryConfig, error) {
	h := s.state.features.httpEmailAddresses
	if h == nil {
		return nil, nil
	}
	owner, err := f.EmailAddresses()
	if err != nil {
		return nil, err
	}
	sessions := s.state.features.session
	if sessions == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_email_addresses"}
	}
	config := &emailhttp.AddressQueryConfig{Network: network, Sessions: sessions.reader, Service: owner, Rate: h.rate, Cookie: sessions.config.Cookie, PolicyRevision: h.revision, Now: h.now, MaximumDuration: h.timeout, AdministrativeTargets: h.administrative}
	if h.localizeGetDenial {
		config.LocalizeGetDenial = f.localizeEmailAddressGetDenial
		config.GetDenialLocaleHints = h.getDenialLocaleHints
	}
	return config, nil
}

const emailAddressGetDeniedMessage = "identity.email.address-get.denied"

// RegisterEmailAddressGetDenial registers Reference's parameter-free
// identity.email.address-get.denied message before the registry is sealed.
func RegisterEmailAddressGetDenial(registry *i18n.ErrorRegistry) error {
	return registry.Register(emailAddressGetDeniedMessage, emailAddressGetDeniedMessage, i18n.ParameterSchema{})
}

type emailAddressGetDenied struct{ cause error }

func (emailAddressGetDenied) Error() string                     { return "identity email address lookup denied" }
func (e emailAddressGetDenied) Unwrap() error                   { return e.cause }
func (emailAddressGetDenied) ErrorIdentity() i18n.ErrorIdentity { return emailAddressGetDeniedMessage }
func (emailAddressGetDenied) SafeParameters() []i18n.SafeParameter {
	return nil
}

func (f FeatureSet) localizeEmailAddressGetDenial(ctx context.Context, req emailhttp.AddressGetDenialLocalizationRequest) (emailhttp.AddressGetDenialLocalization, error) {
	prefs, err := f.passwordLocalePreferences(i18npg.PreferenceCredentials{Bearer: req.Bearer})
	if err != nil {
		return emailhttp.AddressGetDenialLocalization{}, err
	}
	hint := req.AcceptLanguage
	if _, err := i18n.ParseAcceptLanguage(hint); err != nil {
		hint = ""
	}
	explicit, _ := i18n.CanonicalLocale(req.ExplicitLocale)
	cookie := prefs.selected.cookie.read(ctx, req.TenantID, req.Origin, req.LocaleCookie.Token())
	result, err := prefs.Resolve(ctx, i18n.PreferenceKey{TenantID: req.TenantID, SubjectID: req.UserID}, i18n.ResolveInput{
		Explicit: string(explicit), Cookie: cookie, AcceptLanguage: hint, Error: emailAddressGetDenied{cause: req.Cause},
	})
	if err != nil {
		return emailhttp.AddressGetDenialLocalization{}, err
	}
	return emailhttp.AddressGetDenialLocalization{Locale: result.Locale, Message: result.Message}, nil
}

// Format redacts borrowed policy callbacks.
func (HTTPEmailAddressesConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HTTPEmailAddressesConfiguration(redacted)"))
}

// MarshalJSON denies implicit deployment export.
func (HTTPEmailAddressesConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit deployment export.
func (HTTPEmailAddressesConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Format redacts the borrowed fallback recorder and policy scope.
func (EmailAddressStandaloneRateConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.EmailAddressStandaloneRateConfiguration(redacted)"))
}
