package reference

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"slices"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// OAuthConfidentialOIDCConfiguration selects the native managed Basic issuer
// over the primary password-session and durable admission graph. Managed OIDC
// clients use the default public subject and openid only. The native protocol
// still requires at least one configured Basic OAuth client. SigningAuthority
// is borrowed for this issuer and must outlive the stores; the Reference
// administration handle uses native durable signing lifecycle operations.
// Construction performs no IO and selects no routes.
type OAuthConfidentialOIDCConfiguration struct {
	Protocol              oauth.Config
	Schema                string
	TokenKeys             []oauth.TokenDigestKey
	ActiveTokenKeyVersion uint32
	IntentKey             [32]byte
	ActiveEnvelopeKeyID   string
	Coordinator           kernel.CoordinatorConfig
	RequestKeys           kernel.RequestKeyConfig
	PolicyID              string
	Counters              riskpg.Config
	SigningAuthority      *oauth.SigningAuthority
	SubjectKey            [32]byte
}

func (OAuthConfidentialOIDCConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.OAuthConfidentialOIDCConfiguration(redacted)"))
}
func (OAuthConfidentialOIDCConfiguration) MarshalJSON() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}
func (OAuthConfidentialOIDCConfiguration) MarshalText() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

// HTTPOAuthConfidentialOIDCConfiguration selects authorization, continuation,
// token, revocation and OIDC read routes for the configured issuer. Namespace
// identifies the shared protocol rate budget, not a local fallback.
type HTTPOAuthConfidentialOIDCConfiguration struct {
	Namespace            string
	EmergencyMaximumKeys int
	Degraded             func(context.Context, identityhttp.SafeRateEvent) error
}

type oauthConfidentialOIDCState struct {
	core       *oauth.Service
	provider   *oidc.Service
	signing    *oauth.SigningService
	issuer     oauth.Issuer
	tenant     identity.TenantID
	schema     string
	cookie     session.CookiePolicy
	maximum    time.Duration
	transport  *HTTPOAuthConfidentialOIDCConfiguration
	rateBudget time.Duration
}

func (s *storeState) composeOAuthConfidentialOIDC(c StoreConfiguration, d ReferenceDependencies, sessions *sessionState) (*oauthConfidentialOIDCState, error) {
	p := c.OAuthConfidentialOIDC
	if p == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_oauth_confidential_oidc"}
	keys, keyringOK := d.EnvelopeKeys.(*keyring.Provider)
	if !keyringOK || keys == nil || sessions == nil || c.PasswordSignin.MFA != nil || len(c.Session.CSRFKeys) == 0 || p.SigningAuthority == nil {
		return nil, invalid
	}
	if d.PostgreSQL.Raw().Config().ConnConfig.RuntimeParams["search_path"] != "public" ||
		slices.Contains([]string{"public", "audit", "identity", "identity_password", s.config.Schema, c.Session.Native.Execution.Repository.Schema, c.OTP.Store.Schema, c.OTP.Store.PreAuth.Schema}, p.Schema) {
		return nil, invalid
	}
	selected := c.Session.Native
	if _, err := selected.Cookie.DeletionAttributes(); err != nil {
		return nil, invalid
	}
	protocol, err := p.Protocol.Validated()
	if err != nil || !validReferenceConfidentialOIDCProtocol(protocol, c.OTP.Timeout) {
		return nil, invalid
	}
	tenant := protocol.ManagedClients.TenantID
	if !slices.Contains(c.OTP.BootstrapTenantIDs, tenant) || s.tenants[string(tenant)] == nil ||
		!sameReferenceOAuthAdmission(p.Coordinator, p.RequestKeys, c.OTP.RequestKeys.Policy) {
		return nil, invalid
	}
	counters := p.Counters
	if counters.Schema != s.config.Schema || counters.PolicyVersion != p.RequestKeys.Policy.PolicyVersion || !counters.EnforceLockouts ||
		counters.CommandCounters == nil || counters.LockoutMutations != nil || counters.RetainCounterKeyVersions ||
		counters.UseIssuer != nil || counters.UseCounters != nil || len(counters.CaptchaCustody) != 0 {
		return nil, invalid
	}
	counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: counters.CommandCounters.Policy, Keys: s.keys}
	if _, ok := selected.Execution.Clock.(clock.System); !ok {
		return nil, invalid
	}
	selected.Validation.Clock = selected.Execution.Clock
	profile := sessionpg.SessionServiceConfig{Repository: selected.Execution.Repository, Profile: sessionpg.IdentifierAdmissionConfig(selected.Execution.Profile), Validation: selected.Validation}
	store, err := oauthpg.NewBearerUserInfoStore(d.PostgreSQL, oauthpg.Config{
		Schema: p.Schema, Protocol: protocol, Session: profile, CSRFKeys: c.Session.CSRFKeys,
		TokenKeys: p.TokenKeys, ActiveTokenKeyVersion: p.ActiveTokenKeyVersion, IntentKey: p.IntentKey,
		ActiveEnvelopeKeyID: p.ActiveEnvelopeKeyID, Coordinator: p.Coordinator, RequestKeys: p.RequestKeys,
		PolicyID: p.PolicyID, Counters: counters, ConsentManagement: true, ClientSecretRotation: true,
	}, keys)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_store"}
	}
	primary, err := sessionpg.NewSessionService(d.PostgreSQL, profile)
	if err != nil {
		return nil, invalid
	}
	core, err := oauth.NewService(protocol, oauth.Dependencies{Store: store, Sessions: primary, Clients: store})
	if err != nil {
		return nil, invalid
	}
	signing, err := oauth.NewSigningService(p.SigningAuthority, store)
	if err != nil {
		return nil, invalid
	}
	issuer := protocol.Issuer.String()
	provider, err := oidc.NewService(oidc.Config{Issuer: protocol.Issuer, JWKSURI: issuer + "/.well-known/jwks.json",
		UserInfoEndpoint: issuer + "/oauth2/userinfo", Signing: signing, SubjectKey: p.SubjectKey,
		Clock: protocol.Clock, MaximumDuration: protocol.MaximumDuration}, core)
	if err != nil {
		return nil, invalid
	}
	composed, err := core.WithOIDC(provider)
	if err != nil {
		return nil, invalid
	}
	state := &oauthConfidentialOIDCState{core: composed, provider: provider, signing: signing, issuer: protocol.Issuer,
		tenant: tenant, schema: p.Schema, cookie: selected.Cookie, maximum: protocol.MaximumDuration}
	if c.HTTPOAuthConfidentialOIDC != nil {
		if s.httpRate == nil || c.HTTPRate == nil || c.HTTPOAuthConfidentialOIDC.Namespace == "" {
			return nil, invalid
		}
		transport := *c.HTTPOAuthConfidentialOIDC
		state.transport, state.rateBudget = &transport, c.HTTPRate.MaximumDuration
	}
	return state, nil
}

func validReferenceConfidentialOIDCProtocol(p oauth.Config, graphBudget time.Duration) bool {
	m := p.ManagedClients
	if _, ok := p.Clock.(clock.System); !ok || p.MaximumDuration > graphBudget || m == nil || !m.ConfidentialOIDC ||
		!slices.Equal(p.OIDCScopes.Scopes(), []string{"openid"}) || len(m.ConfidentialOIDCScopes) != 0 || m.ConfidentialOIDCUpdates ||
		m.PublicClients || m.DynamicRegistration != nil || m.DeviceAuthorization || len(m.Workloads) != 0 ||
		len(m.PairwiseRegistrations) != 0 || len(p.SectorRegistrations) != 0 ||
		p.WorkloadExchange != nil || p.HumanCodeExchange != nil || p.APIKeyExchange != nil || p.OwningClientIntrospection {
		return false
	}
	issuer := p.Issuer.String()
	if !p.Discovery.Enabled || p.Discovery.AuthorizationEndpoint != issuer+"/oauth2/authorize" ||
		p.Discovery.TokenEndpoint != issuer+"/oauth2/token" || p.Discovery.RevocationEndpoint != issuer+"/oauth2/revoke" {
		return false
	}
	for _, client := range p.Clients {
		if client.Public || client.AuthenticationMethod != "client_secret_basic" || client.Workload != nil ||
			client.DeviceAuthorization || client.SubjectRegistration != nil || slices.Contains(client.Scopes, "openid") {
			return false
		}
	}
	return true
}

// OAuthConfidentialOIDCAdministration exposes only in-process administration
// for the selected issuer. Calls respect FeatureSet initialization and lifetime.
type OAuthConfidentialOIDCAdministration struct{ state *storeState }

// OAuthConfidentialOIDCAdministration returns the selected issuer's trusted
// signing and native authorized client-registration operations. It mounts no
// administration route and does not begin a transaction.
func (f FeatureSet) OAuthConfidentialOIDCAdministration() (OAuthConfidentialOIDCAdministration, error) {
	if f.state == nil || f.state.features == nil || f.state.features.oauthConfidentialOIDC == nil {
		return OAuthConfidentialOIDCAdministration{}, identity.UnavailableError{}
	}
	return OAuthConfidentialOIDCAdministration{state: f.state}, nil
}

// CreateClient delegates password freshness, authorization, original request
// custody and reveal-once client secret issuance to the native service.
func (a OAuthConfidentialOIDCAdministration) CreateClient(ctx context.Context, req oauth.ClientManagementRequest) (oauth.ClientManagementResult, error) {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return oauth.ClientManagementResult{}, err
	}
	defer done()
	return a.state.features.oauthConfidentialOIDC.core.ClientCreate(work, req)
}

// InstallSigningKey registers an operator-supplied key through the native
// signing lifecycle. Installation alone does not publish or select it.
func (a OAuthConfidentialOIDCAdministration) InstallSigningKey(ctx context.Context, kid string, key *ecdsa.PrivateKey) error {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return err
	}
	defer done()
	return a.state.features.oauthConfidentialOIDC.signing.Install(work, kid, key)
}

// ActivateSigningKey selects an already published key through the native
// lifecycle. It cannot activate out of order or bypass durable authority.
func (a OAuthConfidentialOIDCAdministration) ActivateSigningKey(ctx context.Context, kid string) error {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return err
	}
	defer done()
	return a.state.features.oauthConfidentialOIDC.signing.Activate(work, kid)
}
