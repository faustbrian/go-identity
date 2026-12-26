package reference

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"slices"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// OAuthOrganizationAPIKeyExchangeConfiguration selects configured Basic clients
// and one immutable organization in an explicit tenant. The selected native
// Organization and organization-owned APIKey graph supplies actual authority;
// neither request input nor a creator's USER identity can replace it. OAuth uses
// a dedicated schema and client namespace. Install the complete native history
// and explicitly bootstrap configured clients before initialization. Selecting
// ResourceVerification adds a native local verifier independently of HTTP.
type OAuthOrganizationAPIKeyExchangeConfiguration struct {
	Protocol              oauth.Config
	Schema                string
	TenantID              identity.TenantID
	OrganizationID        apikey.OrganizationID
	ClientPolicyNamespace string
	TokenKeys             []oauth.TokenDigestKey
	ActiveTokenKeyVersion uint32
	IntentKey             [32]byte
	ActiveEnvelopeKeyID   string
	ResourceVerification  *oauth.OrganizationResourceVerificationConfig
	// AccessSubjectKey keys the opaque external sub of this issuer's users (JWT
	// access and introspection), so no response carries a raw user ID. It is
	// required when the issuer uses JWT access or owning-client introspection,
	// is never rotated (a new key re-identifies every user to every client),
	// and is dedicated: never a digest, intent, envelope or signing key.
	AccessSubjectKey [32]byte
	// AccessSigning is the ES256 authority for RFC 9068 JWT access. It is
	// required exactly when Protocol.AccessFormat is JWT, which also requires
	// the HTTP routes; the same authority signs every access token and backs
	// the issuer's only JWKS route.
	AccessSigning *oauth.SigningAuthority
}

// Format redacts configured client, token and envelope custody.
func (OAuthOrganizationAPIKeyExchangeConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.OAuthOrganizationAPIKeyExchangeConfiguration(redacted)"))
}

// MarshalJSON rejects implicit export of deployment custody.
func (OAuthOrganizationAPIKeyExchangeConfiguration) MarshalJSON() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

// MarshalText rejects implicit export of deployment custody.
func (OAuthOrganizationAPIKeyExchangeConfiguration) MarshalText() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

// HTTPOAuthOrganizationAPIKeyExchangeConfiguration selects only the named HTTPS
// routes at the configured issuer. Token exposes the keyed modern organization
// profile, never USER, human or workload exchange. Namespace selects the shared
// native HTTP admission budget; introspection requires owning-client selection.
type HTTPOAuthOrganizationAPIKeyExchangeConfiguration struct {
	Token, Introspect, Revoke bool
	Namespace                 string
	// EmergencyMaximumKeys and Degraded configure the rate.safe owner of the
	// JWKS route, which JWT access mounts with these routes. Both are
	// required exactly when the exchange issuer uses JWT access.
	EmergencyMaximumKeys int
	Degraded             func(context.Context, identityhttp.SafeRateEvent) error
}

type oauthOrganizationAPIKeyExchangeState struct {
	store       *oauthpg.Store
	service     *oauth.Service
	verifier    *oauth.OrganizationResourceVerifier
	clientIDs   []string
	issuer      string
	tenant      identity.TenantID
	timeout     time.Duration
	http        *HTTPOAuthOrganizationAPIKeyExchangeConfiguration
	rateTimeout time.Duration
	// accessSigning is the store-bound signing service of JWT access, nil for
	// opaque access; the JWKS route serves exactly its published keys.
	accessSigning *oauth.SigningService
	// accessCustody guards readiness of JWT access; nil for opaque access.
	accessCustody *accessSigningCustody
	schema        string
}

func selectedOAuthOrganizationAPIKeyExchangeSchema(c StoreConfiguration) (string, error) {
	p, h := c.OAuthOrganizationAPIKeyExchange, c.HTTPOAuthOrganizationAPIKeyExchange
	schema := c.RetainOAuthOrganizationAPIKeyExchangeHistorySchema
	if p == nil && h == nil && schema == "" {
		return "", nil
	}
	invalid := identity.InvalidInputError{Field: "reference_oauth_organization_api_key_exchange"}
	// Each historical OAuth layout has one namespace. The organization source
	// retains the original native prefix, not a second USER runtime owner.
	if c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.OAuthDevice != nil ||
		c.OAuthUserAPIKeyExchange != nil || c.RetainOAuthUserAPIKeyExchangeHistorySchema != "" ||
		c.OAuthConfidentialOIDC != nil || c.OAuthPublicOIDC != nil ||
		c.Passkey != nil && c.Passkey.Standalone != nil || h != nil && p == nil {
		return "", invalid
	}
	if p != nil {
		if p.Schema == "" || schema != "" && schema != p.Schema || c.Organization == nil ||
			c.APIKey == nil || !c.APIKey.OrganizationOwned || c.OTP == nil || c.Session == nil || c.PasswordSignin == nil {
			return "", invalid
		}
		schema = p.Schema
	}
	if schema == c.Velocity.Schema || c.Session != nil && schema == c.Session.Native.Execution.Repository.Schema ||
		slices.Contains([]string{"public", "identity", "audit", "identity_api_keys"}, schema) {
		return "", invalid
	}
	if _, err := (oauthpg.MigrationSource{Schema: schema, Version: 1}).Load(context.Background()); err != nil {
		return "", invalid
	}
	return schema, nil
}

func (s *storeState) composeOAuthOrganizationAPIKeyExchange(c StoreConfiguration, d ReferenceDependencies, keys *apiKeyState, organizations *organizationState) (*oauthOrganizationAPIKeyExchangeState, error) {
	p := c.OAuthOrganizationAPIKeyExchange
	if p == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_oauth_organization_api_key_exchange"}
	keyringProvider, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keyringProvider == nil || c.Organization == nil || organizations == nil || organizations.repository == nil ||
		c.APIKey == nil || !c.APIKey.OrganizationOwned || keys == nil || keys.native == nil || !keys.organization ||
		c.OTP == nil || c.Session == nil || c.PasswordSignin == nil || s.tenants[string(p.TenantID)] == nil ||
		!slices.Contains(c.OTP.BootstrapTenantIDs, p.TenantID) {
		return nil, invalid
	}
	if _, ok := p.Protocol.Clock.(clock.System); !ok {
		return nil, invalid
	}
	protocol, err := p.Protocol.Validated()
	if err != nil || protocol.APIKeyExchange == nil || protocol.APIKeyExchange.LegacySHA256 || protocol.ManagedClients != nil ||
		protocol.HumanCodeExchange != nil || protocol.WorkloadExchange != nil || len(protocol.OIDCScopes.Scopes()) != 0 {
		return nil, invalid
	}
	clientIDs := make([]string, 0, len(protocol.Clients))
	for _, client := range protocol.Clients {
		if !client.APIKeyExchange || client.Public || client.AuthenticationMethod != "client_secret_basic" || client.Workload != nil ||
			client.DeviceAuthorization || client.HumanCodeExchange {
			return nil, invalid
		}
		clientIDs = append(clientIDs, client.ID)
	}
	// JWT access needs the HTTP routes, which mount its only JWKS route, and a
	// signing authority that can sign for the whole access lifetime.
	jwt, h := protocol.AccessFormat == oauth.AccessFormatJWT, c.HTTPOAuthOrganizationAPIKeyExchange
	if jwt != (p.AccessSigning != nil) || jwt && (h == nil || p.AccessSigning.MaximumTTL() < protocol.AccessTTL || h.Degraded == nil || h.EmergencyMaximumKeys <= 0) ||
		!jwt && h != nil && (h.Degraded != nil || h.EmergencyMaximumKeys != 0) {
		return nil, invalid
	}
	state := &oauthOrganizationAPIKeyExchangeState{clientIDs: clientIDs, issuer: protocol.Issuer.String(), tenant: p.TenantID, timeout: protocol.MaximumDuration, schema: p.Schema}
	if selected := c.HTTPOAuthOrganizationAPIKeyExchange; selected != nil {
		if s.httpRate == nil || c.HTTPRate == nil || !(selected.Token || selected.Introspect || selected.Revoke) ||
			selected.Namespace == "" || selected.Introspect && !protocol.OwningClientIntrospection {
			return nil, invalid
		}
		httpConfig := *selected
		state.http, state.rateTimeout = &httpConfig, c.HTTPRate.MaximumDuration
	}
	requestKeys := c.OTP.RequestKeys
	requestKeys.Policy.Clock = clock.System{}
	coordinator := c.OTP.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &requestKeys.Policy, &requestKeys.Policy
	// Configured-Basic registration still needs its genuine session dependency;
	// this dependency does not make browser USER authority an organization owner.
	selected := c.Session.Native
	selected.Validation.Clock = selected.Execution.Clock
	sessionConfig := sessionpg.SessionServiceConfig{Repository: selected.Execution.Repository,
		Profile: c.PasswordSignin.Native.Profile, Validation: selected.Validation}
	native := oauthpg.Config{
		Schema: p.Schema, Protocol: protocol, Session: sessionConfig, CSRFKeys: c.Session.CSRFKeys,
		TokenKeys: p.TokenKeys, ActiveTokenKeyVersion: p.ActiveTokenKeyVersion,
		IntentKey: p.IntentKey, ActiveEnvelopeKeyID: p.ActiveEnvelopeKeyID, Coordinator: coordinator, RequestKeys: requestKeys,
		PolicyID: "reference-oauth-organization-api-key", Counters: c.APIKey.Counters, AccessSigning: p.AccessSigning,
		AccessSubjectKey: p.AccessSubjectKey, AccessSubjectSource: keyedAccessSubject(p.AccessSubjectKey, p.IntentKey, p.TokenKeys),
	}
	// The native organization constructor requires Config.APIKeyExchange unset:
	// one explicit source owns selection, and the actual organization-enabled
	// APIKey service supplies the primary authority and current credential fence.
	source := oauthpg.OrganizationAPIKeyExchangeConfig{
		Source: oauthpg.APIKeyExchangeConfig{
			TenantID: p.TenantID, Configuration: c.APIKey.Configuration, Source: keys.native, ClientPolicyNamespace: p.ClientPolicyNamespace,
		},
		OrganizationID: p.OrganizationID,
	}
	state.store, err = oauthpg.NewOrganizationAPIKeyExchangeStore(d.PostgreSQL, native, keyringProvider, source)
	if err != nil {
		return nil, invalid
	}
	if jwt {
		// The JWKS route's signing service binds the same authority to the same
		// store lifecycle the issuer signs through, never a second authority.
		if state.accessSigning, err = oauth.NewSigningService(p.AccessSigning, state.store); err != nil {
			return nil, invalid
		}
		state.accessCustody = newAccessSigningCustody(d.PostgreSQL, p.Schema, p.AccessSigning)
	}
	sessions, err := sessionpg.NewSessionService(d.PostgreSQL, sessionConfig)
	if err != nil {
		return nil, invalid
	}
	state.service, err = oauth.NewService(protocol, oauth.Dependencies{Store: state.store, Sessions: sessions})
	if err != nil || !state.service.ModernOrganizationAPIKeyExchangeRecoveryEnabled() || state.service.ModernUserAPIKeyExchangeEnabled() {
		return nil, invalid
	}
	if p.ResourceVerification != nil {
		if _, ok := p.ResourceVerification.Verification.Clock.(clock.System); !ok {
			return nil, invalid
		}
		state.verifier, err = oauthpg.NewOrganizationResourceVerifier(d.PostgreSQL, native, keyringProvider, source, *p.ResourceVerification)
		if err != nil {
			return nil, invalid
		}
	}
	return state, nil
}

func (n *oauthOrganizationAPIKeyExchangeState) check(ctx context.Context) error {
	for _, clientID := range n.clientIDs {
		if err := n.store.CheckModernOrganizationAPIKeyExchangeClient(ctx, clientID); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return identity.UnavailableError{}
		}
	}
	return ctx.Err()
}

// BootstrapOAuthOrganizationAPIKeyExchangeClient is an explicit trusted
// installation step, never a request route. After the complete native history
// is installed, it binds the configured Basic client to its initial native
// epoch. Original bootstrap cannot reset a withdrawn epoch or choose an owner.
func (s StoreSet) BootstrapOAuthOrganizationAPIKeyExchangeClient(ctx context.Context, req oauth.IntrospectRequest) error {
	work, done, err := s.state.enterFeature(ctx, false)
	if err != nil {
		return err
	}
	defer done()

	n := s.state.features.oauthOrganizationAPIKey
	if n == nil {
		return identity.UnavailableError{}
	}
	if err := s.requireOAuthOrganizationAPIKeyExchangeMigrations(work); err != nil {
		return err
	}
	return n.store.BootstrapAPIKeyExchangeClient(work, req)
}

// VerifyOAuthOrganizationAPIKeyAccess verifies opaque access against the fixed
// native organization resource policy and current organization/key/client and
// lineage owners. The principal is never a browser session or USER identity.
// Graph close cancels verification; independent calls are concurrency-safe.
func (f FeatureSet) VerifyOAuthOrganizationAPIKeyAccess(ctx context.Context, req oauth.ResourceVerifyRequest) (oauth.OrganizationResourcePrincipal, error) {
	work, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return oauth.OrganizationResourcePrincipal{}, err
	}
	defer done()

	n := f.state.features.oauthOrganizationAPIKey
	if n == nil || n.verifier == nil {
		return oauth.OrganizationResourcePrincipal{}, identity.UnavailableError{}
	}
	return n.verifier.Verify(work, req)
}

// OAuthOrganizationAPIKeyExchangeAdministration is the selected JWT access
// ORGANIZATION API-key exchange issuer's in-process signing administration.
// Calls respect FeatureSet initialization and lifetime.
type OAuthOrganizationAPIKeyExchangeAdministration struct{ state *storeState }

// OAuthOrganizationAPIKeyExchangeAdministration returns the signing
// administration of an exchange issuer that uses JWT access. It mounts no
// route and begins no transaction; an opaque issuer has none.
func (f FeatureSet) OAuthOrganizationAPIKeyExchangeAdministration() (OAuthOrganizationAPIKeyExchangeAdministration, error) {
	if f.state == nil || f.state.features == nil || f.state.features.oauthOrganizationAPIKey == nil || f.state.features.oauthOrganizationAPIKey.accessSigning == nil {
		return OAuthOrganizationAPIKeyExchangeAdministration{}, identity.UnavailableError{}
	}
	return OAuthOrganizationAPIKeyExchangeAdministration(f), nil
}

// InstallAccessSigningKey registers an operator-supplied ES256 key through the
// native signing lifecycle. Installation alone neither publishes nor selects
// it; the JWKS route publishes it, and ActivateAccessSigningKey selects it.
func (a OAuthOrganizationAPIKeyExchangeAdministration) InstallAccessSigningKey(ctx context.Context, kid string, key *ecdsa.PrivateKey) error {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return err
	}
	defer done()
	return a.state.features.oauthOrganizationAPIKey.accessSigning.Install(work, kid, key)
}

// PublishAccessSigningKeys durably publishes every installed key and returns
// the published public keys, as the JWKS route does on read.
func (a OAuthOrganizationAPIKeyExchangeAdministration) PublishAccessSigningKeys(ctx context.Context) ([]oauth.PublicSigningKey, error) {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return nil, err
	}
	defer done()
	return a.state.features.oauthOrganizationAPIKey.accessSigning.PublicKeys(work)
}

// ActivateAccessSigningKey selects an already published key through the
// native lifecycle. It cannot activate out of order or bypass durable state.
func (a OAuthOrganizationAPIKeyExchangeAdministration) ActivateAccessSigningKey(ctx context.Context, kid string) error {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return err
	}
	defer done()
	return a.state.features.oauthOrganizationAPIKey.accessSigning.Activate(work, kid)
}
