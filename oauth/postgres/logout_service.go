package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// LogoutServiceConfig selects RP-Initiated Logout for identity/oauth cookie
// sessions. Providers without an end-session endpoint support local-only
// logout. CallbackURI is the exact completion route on Origin that every
// logout-enabled provider must list in its post-logout redirect allowlist;
// FinalRedirectAllowlist independently bounds the application page a
// completed logout may redirect to. Install MigrationSource, LogoutMigrationSource,
// the session OAuthLogoutMigrationSource and prepared request keys first.
//
// ProviderAuthority is optional. When set, a provider whose current primary
// record is disabled or selects another profile version starts local-only
// logout. When nil, the configured provider set is the enablement.
//
// OAuthMFA additionally reads and logs out completed OAuth-primary MFA
// sessions, fencing the session's recorded TOTP or OTP factor at its original
// generation. Select it only with the session OAuthMFAMigrationSource and the
// mfa/postgres factor history installed; false keeps single-factor logout.
type LogoutServiceConfig struct {
	Schema, ConfigurationID, PolicyID, Origin, CallbackURI string
	FinalRedirectAllowlist                                 []string
	Providers                                              []oauth.Provider
	ProviderAuthority                                      *ProviderAuthority
	Session                                                sessionpg.SessionServiceConfig
	CSRFKeys                                               []session.CSRFKey
	Coordinator                                            kernel.CoordinatorConfig
	ActorID                                                identity.ActorID
	MaximumDuration, StateLifetime                         time.Duration
	AuditRetentionPolicyVersion                            uint64
	IntentKey                                              [32]byte
	CurrentStateKeyVersion                                 uint32
	StateKeys                                              map[uint32][32]byte
	CurrentEnvelopeKey                                     string
	EnvelopeKeys                                           map[string][]byte
	OAuthMFA                                               bool
}

// LogoutStartRequest selects the provider of the current OAuth session and one
// caller-owned retry key. FinalRedirect is an application page, not the
// provider's post-logout redirect URI; empty selects no final redirect.
type LogoutStartRequest struct {
	TenantID       identity.TenantID
	ProviderID     string
	IdempotencyKey identity.IdempotencyKey
	FinalRedirect  string
}

// LogoutBrowser carries the original session cookie and its CSRF token. The
// transport supplies Origin from its trusted configuration, never a header.
type LogoutBrowser struct {
	Session auth.BearerCredential
	CSRF    session.CSRFToken
	Origin  string
}

// LogoutOutcome is the disclosed result of a logout start or completion.
type LogoutOutcome uint8

const (
	// LogoutUnknownReconciliation means the commit acknowledgement was lost;
	// retry with the same idempotency key. No redirect is disclosed.
	LogoutUnknownReconciliation LogoutOutcome = iota
	// LogoutProviderRedirect sends the browser to the provider's end-session endpoint.
	LogoutProviderRedirect
	// LogoutLocalOnly revoked the local session; the provider offers no logout.
	LogoutLocalOnly
	// LogoutRedirect completed logout and redirects to the allowlisted final page.
	LogoutRedirect
	// LogoutProviderComplete completed logout with no final redirect.
	LogoutProviderComplete
	// LogoutProviderError means the provider reported an error; never redirects.
	LogoutProviderError
	// LogoutTimeout means the provider returned after the state expired; never redirects.
	LogoutTimeout
)

// LogoutResult is one logout outcome. Redirect is non-empty only for
// LogoutProviderRedirect and LogoutRedirect.
type LogoutResult struct {
	Outcome  LogoutOutcome
	Result   identity.CommandResult
	redirect string
}

// Redirect returns the exact allowlisted redirect target, or empty.
func (r LogoutResult) Redirect() string { return r.redirect }

// Format redacts the redirect, which may carry one-use logout state.
func (LogoutResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.LogoutResult(redacted)"))
}

// MarshalJSON refuses accidental logout-state serialization.
func (LogoutResult) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_logout"}
}

// MarshalText refuses accidental logout-state serialization.
func (LogoutResult) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_logout"}
}

// Format redacts the cookie and CSRF token.
func (LogoutBrowser) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.LogoutBrowser(redacted)"))
}

// MarshalJSON refuses bearer serialization.
func (LogoutBrowser) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_logout"}
}

// MarshalText refuses bearer serialization.
func (LogoutBrowser) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_logout"}
}

// Format redacts keys and policy.
func (LogoutServiceConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.LogoutServiceConfig(redacted)"))
}

// MarshalJSON refuses key serialization.
func (LogoutServiceConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

// MarshalText refuses key serialization.
func (LogoutServiceConfig) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

// LogoutService owns OAuth RP-Initiated Logout custody and the original local
// session revocation. It exposes no HTTP route and performs no provider IO.
// The pool is borrowed; configuration is immutable after construction.
type LogoutService struct {
	pool          *database.Pool
	directory     *kernel.Repository
	sessions      *session.SessionService
	retained      *sessionpg.Repository
	effect        *sessionpg.OAuthLogoutEffect
	profiles      map[string]oauth.ProviderProfile
	finalRedirect map[string]struct{}
	envelope      logoutEnvelope
	requestKeys   kernel.RequestKeyConfig
	config        func() LogoutServiceConfig
}

// Format redacts the service.
func (*LogoutService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.LogoutService(redacted)"))
}

// NewLogoutService validates and snapshots the selection without IO.
func NewLogoutService(pool *database.Pool, c LogoutServiceConfig) (*LogoutService, error) {
	invalid := identity.InvalidInputError{Field: "oauth_logout_configuration"}
	if pool == nil || pool.Raw() == nil || !rpSchemaName(c.Schema) || !rpASCII(c.ConfigurationID, 1, 96) || !rpASCII(c.PolicyID, 1, 128) ||
		c.IntentKey == ([32]byte{}) || c.AuditRetentionPolicyVersion == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		c.StateLifetime < time.Minute || c.StateLifetime > logoutMaximumLifetime || c.Coordinator.MaximumDuration > c.MaximumDuration ||
		c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil || c.Coordinator.QueryPolicy.PolicyVersion != c.Coordinator.AdmissionPolicy.PolicyVersion ||
		len(c.Coordinator.RetainedFingerprintKeys) == 0 || len(c.Coordinator.RetainedFingerprintKeys) > 32 ||
		c.CurrentStateKeyVersion == 0 || c.StateKeys[c.CurrentStateKeyVersion] == ([32]byte{}) || len(c.StateKeys) > 32 ||
		len(c.CSRFKeys) == 0 || len(c.CSRFKeys) > 4 || !rpASCII(string(c.ActorID), 1, 128) || c.CurrentEnvelopeKey == "" ||
		len(c.FinalRedirectAllowlist) > 64 || len(c.Providers) == 0 {
		return nil, invalid
	}
	if _, err := oauth.NewValidatedCallbackURL(c.Origin, []string{c.Origin}); err != nil || strings.Contains(c.Origin[len("https://"):], "/") || strings.ContainsAny(c.Origin, "?#") {
		return nil, invalid
	}
	callback, err := url.Parse(c.CallbackURI)
	if _, valid := oauth.NewValidatedCallbackURL(c.CallbackURI, []string{c.CallbackURI}); valid != nil || err != nil || callback.Scheme+"://"+callback.Host != c.Origin || callback.RawQuery != "" {
		return nil, invalid
	}
	allowed := make(map[string]struct{}, len(c.FinalRedirectAllowlist))
	for _, target := range c.FinalRedirectAllowlist {
		if _, duplicate := allowed[target]; duplicate || target == "" {
			return nil, invalid
		}
		if _, err := oauth.NewValidatedCallbackURL(target, c.FinalRedirectAllowlist); err != nil {
			return nil, invalid
		}
		allowed[target] = struct{}{}
	}
	seen := make(map[uint32]struct{}, len(c.CSRFKeys))
	for _, key := range c.CSRFKeys {
		if _, duplicate := seen[key.Version()]; key.Version() == 0 || duplicate {
			return nil, invalid
		}
		seen[key.Version()] = struct{}{}
	}
	for version, key := range c.StateKeys {
		if version == 0 || key == ([32]byte{}) || key == c.IntentKey {
			return nil, invalid
		}
		for _, aes := range c.EnvelopeKeys {
			if bytes.Equal(key[:], aes) || bytes.Equal(c.IntentKey[:], aes) {
				return nil, invalid
			}
		}
	}
	if _, err := oauth.NewProviderRegistry(c.Providers...); err != nil {
		return nil, invalid
	}
	profiles := make(map[string]oauth.ProviderProfile, len(c.Providers))
	for _, provider := range c.Providers {
		profile := provider.Profile()
		if profile.ID != provider.ID() || profile.Version == 0 || profile.ValidateQueryCallback() != nil {
			return nil, invalid
		}
		// A logout-enabled provider must accept this exact completion route;
		// anything else could never complete and is a deployment error.
		if profile.EndSessionEndpoint != "" && !slices.Contains(profile.PostLogoutRedirectURIs, c.CallbackURI) {
			return nil, invalid
		}
		profiles[profile.ID] = profile
	}
	if c.ProviderAuthority != nil && (c.ProviderAuthority.pool == nil || c.ProviderAuthority.pool.Raw() != pool.Raw()) {
		return nil, invalid
	}
	query, admission := *c.Coordinator.QueryPolicy, *c.Coordinator.AdmissionPolicy
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &admission
	if c.Coordinator.FinalAuthentication != nil {
		selected := *c.Coordinator.FinalAuthentication
		c.Coordinator.FinalAuthentication = &selected
	}
	c.Coordinator.RetainedFingerprintKeys = cloneRPStateKeys(c.Coordinator.RetainedFingerprintKeys)
	c.StateKeys = cloneRPStateKeys(c.StateKeys)
	c.EnvelopeKeys = cloneRPEnvelopeKeys(c.EnvelopeKeys)
	c.Providers = slices.Clone(c.Providers)
	c.FinalRedirectAllowlist = slices.Clone(c.FinalRedirectAllowlist)
	c.CSRFKeys = slices.Clone(c.CSRFKeys)
	c.Session.Validation.LookupKeys = slices.Clone(c.Session.Validation.LookupKeys)
	keys, err := keyring.New(c.EnvelopeKeys)
	if err != nil {
		return nil, invalid
	}
	envelopes, err := envelope.NewService(keys)
	if err != nil {
		return nil, invalid
	}
	reader, err := sessionpg.NewSelectedSessionService(pool, sessionpg.SelectedSessionServiceConfig{
		Repository: c.Session.Repository, Validation: c.Session.Validation,
		Admission: sessionpg.SelectedSessionAdmissionConfig{SingleFactor: sessionpg.SingleFactorSessionAdmissionConfig{OAuth: &c.Session.Profile, OAuthMFA: c.OAuthMFA}},
	})
	if err != nil {
		return nil, invalid
	}
	retained, err := sessionpg.NewRepository(pool, c.Session.Repository)
	if err != nil {
		return nil, invalid
	}
	newEffect := sessionpg.NewOAuthLogoutEffect
	if c.OAuthMFA {
		newEffect = sessionpg.NewOAuthLogoutEffectWithMFA
	}
	effect, err := newEffect(c.Session.Repository, c.Session.Profile)
	if err != nil {
		return nil, invalid
	}
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: c.Session.Repository.MaximumDuration})
	if err != nil {
		return nil, invalid
	}
	requestKeys, err := kernel.NewRequestKeyConfig(c.ConfigurationID+".logout", c.IntentKey, *c.Coordinator.AdmissionPolicy)
	if err != nil {
		return nil, invalid
	}
	s := &LogoutService{pool: pool, directory: directory, sessions: reader, retained: retained, effect: effect, profiles: profiles,
		finalRedirect: allowed, envelope: logoutEnvelope{service: envelopes, currentKey: c.CurrentEnvelopeKey}, requestKeys: requestKeys,
		config: func() LogoutServiceConfig { return c }}
	if _, _, err := s.coordinator(&logoutStartPhase{service: s}); err != nil {
		return nil, invalid
	}
	return s, nil
}

// CheckMFAReadiness is the startup readiness check for the OAuthMFA
// selection: the session store must hold the validated OAuth MFA record and
// continuation constraints, and the mfa/postgres continuation history must
// admit identity.oauth.callback, the only origin of an OAuth MFA session.
// It refuses a service built without OAuthMFA. A schema mismatch is
// ForbiddenError and a failed read UnavailableError; either must stop startup.
func (s *LogoutService) CheckMFAReadiness(ctx context.Context) error {
	if ctx == nil || s == nil || s.config == nil || !s.config().OAuthMFA {
		return identity.InvalidInputError{Field: "oauth_logout_mfa"}
	}
	if err := sessionpg.RequireOAuthMFASessionSchema(ctx, s.pool, s.config().Session.Repository.Schema); err != nil {
		return err
	}
	return mfapg.RequireOAuthContinuationSchema(ctx, s.pool)
}

// FinalRedirectAllowlist returns a copy of the exact final-page allowlist, so
// a composing transport can refuse a narrower allowlist at construction.
func (s *LogoutService) FinalRedirectAllowlist() []string {
	return slices.Clone(s.config().FinalRedirectAllowlist)
}

func (s *LogoutService) policyVersion() uint64 {
	return s.config().Coordinator.AdmissionPolicy.PolicyVersion
}

func (s *LogoutService) coordinator(p kernel.FeatureExecutionContributor) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.directory, auditing, lifecycle, p})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(s.pool, registry, s.config().Coordinator, s.requestKeys)
	return coordinator, registry, err
}

// Start revokes the exact original OAuth cookie session and returns the
// provider end-session redirect only when the coordinator acknowledges the
// same local revocation and one-use state. A provider without logout, or one
// disabled by ProviderAuthority, returns LogoutLocalOnly after the same
// revocation. An unregistered FinalRedirect is refused before any write. A
// revoked cookie can only replay its original keyed request.
func (s *LogoutService) Start(ctx context.Context, request LogoutStartRequest, browser LogoutBrowser) (out LogoutResult, err error) {
	if s == nil || s.config == nil || ctx == nil || !providerScopeID(string(request.TenantID)) || request.IdempotencyKey == (identity.IdempotencyKey{}) {
		return out, identity.InvalidInputError{Field: "oauth_logout_start"}
	}
	if _, known := s.profiles[request.ProviderID]; !known {
		return out, identity.InvalidInputError{Field: "oauth_logout_provider"}
	}
	if _, allowed := s.finalRedirect[request.FinalRedirect]; request.FinalRedirect != "" && !allowed {
		return out, identity.InvalidInputError{Field: "oauth_logout_redirect"}
	}
	if browser.Origin != s.config().Origin {
		return out, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			out, err = LogoutResult{}, identity.UnavailableError{}
		}
	}()
	p := &logoutStartPhase{service: s, request: request, browser: browser}
	defer p.clear()
	if err := p.admitBrowser(ctx); err != nil {
		return out, err
	}
	intent, err := p.requestIntent()
	if err != nil {
		return out, err
	}
	coordinator, registry, err := s.coordinator(p)
	if err != nil {
		return out, err
	}
	scope, caller := p.scope(), p.caller("identity.request-admission", p.DescriptorOperation().OperationID)
	var key kernel.RequestKeyPreparationBinding
	var wire []byte
	if p.historical {
		var found bool
		key, wire, found, err = coordinator.ReadPreparedRequestKey(ctx, scope, request.IdempotencyKey, intent, caller, p.registration(), p)
		if err == nil && !found {
			return out, identity.ForbiddenError{}
		}
	} else {
		key, wire, err = coordinator.ResolvePreparedRequestKey(ctx, scope, request.IdempotencyKey, intent, caller, p.registration(), p)
	}
	defer clear(wire)
	if err != nil {
		var unavailable identity.UnavailableError
		if p.deniedPreparation && errors.As(err, &unavailable) && identity.CallerCause(ctx) == nil {
			return out, identity.ForbiddenError{}
		}
		return out, err
	}
	if _, err := p.RestoreRequestKey(ctx, key, wire); err != nil {
		return out, err
	}
	var result identity.CommandResult
	if p.historical {
		b := p.input.binding()
		result, err = coordinator.RecoverPreparedFeatureCommand(ctx, logoutRecovery(b), p.caller("identity.user", string(b.UserID)), p.registration(), p)
	} else {
		decision, policyErr := s.config().Coordinator.AdmissionPolicy.Authorization.Decide(ctx, p.caller("identity.user", string(p.session.UserID)))
		if policyErr != nil {
			return out, policyErr
		}
		if decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(s.policyVersion()) {
			return out, identity.ForbiddenError{}
		}
		result, err = p.execute(ctx, coordinator, registry)
	}
	if result.Outcome == identity.CommitOutcomeUnknown || result.Outcome == identity.CommitOutcomeInProgress {
		return LogoutResult{Outcome: LogoutUnknownReconciliation, Result: result}, nil
	}
	if err != nil {
		return out, err
	}
	if result.Outcome != identity.CommitOutcomeCommitted || result.Binding != p.input.binding() {
		return out, identity.ForbiddenError{}
	}
	return p.disclose(ctx, result)
}

func logoutRecovery(b identity.CommandBinding) identity.RecoveryQuery {
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
}

func (p *logoutStartPhase) admitBrowser(ctx context.Context) error {
	s := p.service
	tenant := p.request.TenantID
	token, err := session.ParseToken(p.browser.Session.Token())
	if err != nil {
		return identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return identity.ForbiddenError{}
	}
	observed, err := s.sessions.Get(ctx, session.GetRequest{TenantID: tenant, Credential: credential})
	if err != nil {
		return err
	}
	if observed.Authenticated {
		if observed.ValidateAt(s.config().Session.Validation.Clock.Now()) != nil {
			return identity.ForbiddenError{}
		}
		p.observed, p.original = observed, observed.Session
	} else {
		// Storage lookup alone cannot authenticate. Only a retained individually
		// revoked record can enter the read-only keyed recovery path.
		for _, key := range s.config().Session.Validation.LookupKeys {
			digest, err := token.Digest(key, string(tenant))
			if err != nil {
				return identity.ForbiddenError{}
			}
			retained, err := s.retained.Lookup(ctx, tenant, digest)
			if errors.Is(err, sessionpg.ErrRecordAbsent) {
				continue
			}
			if err != nil {
				return err
			}
			if p.historical || !retained.Revoked {
				return identity.ForbiddenError{}
			}
			p.original, p.historical = retained.Session, true
		}
		if !p.historical {
			return identity.ForbiddenError{}
		}
	}
	spec, err := p.original.Bindings()
	if err != nil || spec.TenantID != tenant || spec.Authentication.Proof.Method != "oauth" {
		return identity.ForbiddenError{}
	}
	csrfScope := session.CSRFBinding{TenantID: tenant, SessionID: spec.SessionID, SessionVersion: spec.Version}
	for _, key := range s.config().CSRFKeys {
		if p.original.CSRFState().Check(csrfScope, p.browser.CSRF, key) == nil {
			p.session, p.csrfKey = spec, key
			return nil
		}
	}
	return identity.ForbiddenError{}
}

func (p *logoutStartPhase) scope() kernel.RequestKeyScope {
	return kernel.RequestKeyScope{TenantID: p.session.TenantID, ActorID: identity.ActorID(p.session.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: p.DescriptorOperation().OperationID}
}

func (p *logoutStartPhase) caller(resource, id string) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(p.service.policyVersion()), Request: authorization.Request{
		Tenant: authorization.TenantID(p.session.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(p.session.UserID)},
		Action: authorization.Action(p.DescriptorOperation().OperationID), Resource: authorization.Resource{Type: authorization.ResourceType(resource), ID: authorization.ResourceID(id)},
	}}
}
