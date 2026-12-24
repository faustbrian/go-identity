package reference

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// OAuthUserAPIKeyExchangeConfiguration selects configured Basic exchange
// clients in one explicit tenant. The selected Reference APIKey owner supplies
// USER-key authority and protected counters. Modern is the default profile;
// Protocol.APIKeyExchange.LegacySHA256 requires the owner's independently
// selected verify-only legacy configuration. OAuth must
// use a dedicated schema and client namespace. Authentication, lineage and
// durable effects remain native; no transport input can select a tenant or
// change the authority ceiling. ResourceVerification optionally selects a
// native local verifier independently of HTTP. Install the original native
// migration history and explicitly bootstrap all registrations before startup.
type OAuthUserAPIKeyExchangeConfiguration struct {
	Protocol              oauth.Config
	Schema                string
	TenantID              identity.TenantID
	ClientPolicyNamespace string
	TokenKeys             []oauth.TokenDigestKey
	ActiveTokenKeyVersion uint32
	IntentKey             [32]byte
	ActiveEnvelopeKeyID   string
	ResourceVerification  *oauth.ResourceVerificationConfig
	// AccessSubjectKey keys the opaque external sub of this issuer's users (JWT
	// access and introspection), so no response carries a raw user ID. It is
	// required when the issuer uses JWT access or owning-client introspection,
	// is never rotated (a new key re-identifies every user to every client),
	// and is dedicated: never a digest, intent, envelope or signing key.
	AccessSubjectKey [32]byte
}

func (OAuthUserAPIKeyExchangeConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.OAuthUserAPIKeyExchangeConfiguration(redacted)"))
}

func (OAuthUserAPIKeyExchangeConfiguration) MarshalJSON() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

func (OAuthUserAPIKeyExchangeConfiguration) MarshalText() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

// HTTPOAuthUserAPIKeyExchangeConfiguration selects only the named HTTPS routes
// at the configured issuer. Token uses the independently selected modern or
// legacy USER profile, not workload, web or device grants. Namespace selects the shared native
// HTTP admission budget; introspection needs native owning-client selection.
type HTTPOAuthUserAPIKeyExchangeConfiguration struct {
	Token, Introspect, Revoke bool
	Namespace                 string
}

type oauthUserAPIKeyExchangeState struct {
	store       *oauthpg.Store
	service     *oauth.Service
	verifier    *oauth.UserAPIKeyResourceVerifier
	clientIDs   []string
	issuer      string
	tenant      identity.TenantID
	timeout     time.Duration
	http        *HTTPOAuthUserAPIKeyExchangeConfiguration
	rateTimeout time.Duration
	legacy      bool
}

func selectedOAuthUserAPIKeyExchangeSchema(c StoreConfiguration) (string, error) {
	p, h := c.OAuthUserAPIKeyExchange, c.HTTPOAuthUserAPIKeyExchange
	schema := c.RetainOAuthUserAPIKeyExchangeHistorySchema
	if p == nil && h == nil && schema == "" {
		return "", nil
	}
	invalid := identity.InvalidInputError{Field: "reference_oauth_user_api_key_exchange"}
	// Each historical OAuth layout has one namespace. Selecting incompatible
	// runtime owners in the same graph can neither adopt nor replace a ledger.
	if c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.OAuthDevice != nil ||
		c.Passkey != nil && c.Passkey.Standalone != nil || h != nil && p == nil {
		return "", invalid
	}
	if p != nil {
		if p.Schema == "" || schema != "" && schema != p.Schema || c.APIKey == nil || c.OTP == nil || c.Session == nil {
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

func (s *storeState) composeOAuthUserAPIKeyExchange(c StoreConfiguration, d ReferenceDependencies, keys *apiKeyState) (*oauthUserAPIKeyExchangeState, error) {
	p := c.OAuthUserAPIKeyExchange
	if p == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_oauth_user_api_key_exchange"}
	keyringProvider, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keyringProvider == nil || keys == nil || keys.selfOnly == nil || s.tenants[string(p.TenantID)] == nil || !slices.Contains(c.OTP.BootstrapTenantIDs, p.TenantID) {
		return nil, invalid
	}
	if _, ok := p.Protocol.Clock.(clock.System); !ok {
		return nil, invalid
	}
	protocol, err := p.Protocol.Validated()
	if err != nil || protocol.APIKeyExchange == nil || protocol.ManagedClients != nil ||
		protocol.HumanCodeExchange != nil || protocol.WorkloadExchange != nil || len(protocol.OIDCScopes.Scopes()) != 0 {
		return nil, invalid
	}
	source := c.APIKey.Configuration
	legacy := protocol.APIKeyExchange.LegacySHA256
	if legacy {
		if !keys.legacy {
			return nil, invalid
		}
		source = c.APIKey.LegacyConfiguration
	}
	clientIDs := make([]string, 0, len(protocol.Clients))
	for _, client := range protocol.Clients {
		if !client.APIKeyExchange || client.Public || client.AuthenticationMethod != "client_secret_basic" || client.Workload != nil ||
			client.DeviceAuthorization || client.HumanCodeExchange {
			return nil, invalid
		}
		clientIDs = append(clientIDs, client.ID)
	}
	state := &oauthUserAPIKeyExchangeState{clientIDs: clientIDs, issuer: protocol.Issuer.String(), tenant: p.TenantID, timeout: protocol.MaximumDuration, legacy: legacy}
	if selected := c.HTTPOAuthUserAPIKeyExchange; selected != nil {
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
	// The native configured-Basic registration still requires its genuine
	// session dependency even when Reference mounts only the exchange routes.
	// Borrow the Reference password session owner and retained CSRF keys.
	selected := c.Session.Native
	selected.Validation.Clock = selected.Execution.Clock
	sessionConfig := sessionpg.SessionServiceConfig{Repository: selected.Execution.Repository,
		Profile: c.PasswordSignin.Native.Profile, Validation: selected.Validation}
	native := oauthpg.Config{
		Schema: p.Schema, Protocol: protocol, Session: sessionConfig, CSRFKeys: c.Session.CSRFKeys,
		TokenKeys: p.TokenKeys, ActiveTokenKeyVersion: p.ActiveTokenKeyVersion,
		IntentKey: p.IntentKey, ActiveEnvelopeKeyID: p.ActiveEnvelopeKeyID, Coordinator: coordinator, RequestKeys: requestKeys,
		PolicyID: "reference-oauth-user-api-key", Counters: c.APIKey.Counters,
		AccessSubjectKey: p.AccessSubjectKey, AccessSubjectSource: keyedAccessSubject(p.AccessSubjectKey, p.IntentKey, p.TokenKeys),
		APIKeyExchange: &oauthpg.APIKeyExchangeConfig{
			TenantID: p.TenantID, Configuration: source, Source: keys.selfOnly, ClientPolicyNamespace: p.ClientPolicyNamespace,
		},
	}
	state.store, err = oauthpg.NewStore(d.PostgreSQL, native, keyringProvider)
	if err != nil {
		return nil, invalid
	}
	sessions, err := sessionpg.NewSessionService(d.PostgreSQL, sessionConfig)
	if err != nil {
		return nil, invalid
	}
	state.service, err = oauth.NewService(protocol, oauth.Dependencies{Store: state.store, Sessions: sessions})
	if err != nil || legacy && !state.service.LegacyUserAPIKeyExchangeRecoveryEnabled() || !legacy && !state.service.ModernUserAPIKeyExchangeEnabled() {
		return nil, invalid
	}
	if p.ResourceVerification != nil {
		if _, ok := p.ResourceVerification.Clock.(clock.System); !ok {
			return nil, invalid
		}
		newVerifier := oauthpg.NewUserAPIKeyResourceVerifier
		if legacy {
			newVerifier = oauthpg.NewLegacyUserAPIKeyResourceVerifier
		}
		state.verifier, err = newVerifier(d.PostgreSQL, native, keyringProvider, *p.ResourceVerification)
		if err != nil {
			return nil, invalid
		}
	}
	return state, nil
}

func (n *oauthUserAPIKeyExchangeState) check(ctx context.Context) error {
	checkClient := n.store.CheckModernUserAPIKeyExchangeClient
	if n.legacy {
		checkClient = n.store.CheckLegacyUserAPIKeyExchangeClient
	}
	for _, clientID := range n.clientIDs {
		if err := checkClient(ctx, clientID); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return identity.UnavailableError{}
		}
	}
	return ctx.Err()
}

// BootstrapOAuthUserAPIKeyExchangeClient is an explicit trusted installation
// step, never a request route. It binds the actual configured Basic client to
// its initial native epoch after migration. Repeating the original bootstrap
// cannot reset a withdrawn epoch. No request custody is retained by Reference.
func (s StoreSet) BootstrapOAuthUserAPIKeyExchangeClient(ctx context.Context, req oauth.IntrospectRequest) error {
	work, done, err := s.state.enterFeature(ctx, false)
	if err != nil {
		return err
	}
	defer done()
	n := s.state.features.oauthUserAPIKey
	if n == nil {
		return identity.UnavailableError{}
	}
	if err := s.requireOAuthUserAPIKeyExchangeMigrations(work); err != nil {
		return err
	}
	return n.store.BootstrapAPIKeyExchangeClient(work, req)
}

// VerifyOAuthUserAPIKeyAccess verifies an opaque access token against the
// selected immutable resource policy. Only the native verifier can establish
// current USER, key, lineage and client authority; Reference never treats the
// result as a browser session. Close cancels in-flight verification.
func (f FeatureSet) VerifyOAuthUserAPIKeyAccess(ctx context.Context, req oauth.ResourceVerifyRequest) (oauth.UserAPIKeyResourcePrincipal, error) {
	work, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return oauth.UserAPIKeyResourcePrincipal{}, err
	}
	defer done()
	n := f.state.features.oauthUserAPIKey
	if n == nil || n.verifier == nil {
		return oauth.UserAPIKeyResourcePrincipal{}, identity.UnavailableError{}
	}
	return n.verifier.Verify(work, req)
}
