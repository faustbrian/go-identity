package reference

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"slices"
	"time"

	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// OAuthSessionAccessConfiguration selects one configured public client and
// one primary password-session tenant. The native owners handle consent,
// one-use proof custody, JWT issuance, signing and current resource access.
// EnableHTTP adds only the two private routes and uses the existing HTTPRate
// graph. A zero ResourceCache keeps verification on the primary store.
type OAuthSessionAccessConfiguration struct {
	Protocol              oauth.Config
	TenantID              identity.TenantID
	Schema                string
	TokenKeys             []oauth.TokenDigestKey
	ActiveTokenKeyVersion uint32
	IntentKey             [32]byte
	ActiveEnvelopeKeyID   string
	Coordinator           kernel.CoordinatorConfig
	RequestKeys           kernel.RequestKeyConfig
	PolicyID              string
	Counters              riskpg.Config
	ProofIssuer           issuerpg.IssuerConfig
	ProofPreparation      issuerpg.IssuancePreparationConfig
	ProofLifetime         time.Duration
	Access                oauthpg.SessionAccessConfig
	ResourceCache         oauth.ResourceCachePolicy
	EnableHTTP            bool
	// AccessSubjectKey keys the opaque external sub of this issuer's users (JWT
	// access and introspection), so no response carries a raw user ID. It is
	// required when the issuer uses JWT access or owning-client introspection,
	// is never rotated (a new key re-identifies every user to every client),
	// and is dedicated: never a digest, intent, envelope or signing key.
	AccessSubjectKey [32]byte
}

func (OAuthSessionAccessConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.OAuthSessionAccessConfiguration(redacted)"))
}
func (OAuthSessionAccessConfiguration) MarshalJSON() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}
func (OAuthSessionAccessConfiguration) MarshalText() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

type oauthSessionAccessState struct {
	tenant           identity.TenantID
	schema           string
	issuer           oauth.Issuer
	client           string
	clock            oauth.Clock
	maximum          time.Duration
	cookie           session.CookiePolicy
	core             *oauth.Service
	signing          *oauth.SigningService
	proofs           *oauthpg.SessionAccessProofService
	access           *oauthpg.SessionAccessService
	verify           *oauth.ResourceVerifier
	membershipVerify *oauth.HumanMembershipResourceVerifier
	rate             *identityhttp.KeyedSecretRateLimiter
}

// ComposeStoresWithOAuthSessionAccess opts into the private session JWT profile
// on the primary password-session and durable admission graph. It selects no
// device, standard token endpoint or discovery. Apply the selected native
// history, then install, publish and activate a signing key before issuance.
// Construction performs no network or database work.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServer).
func ComposeStoresWithOAuthSessionAccess(c StoreConfiguration, d ReferenceDependencies, selection OAuthSessionAccessConfiguration) (StoreSet, error) {
	if c.OTP == nil || c.Delivery == nil || c.Session == nil || c.PasswordSignin == nil || c.DurableAdmission == nil ||
		c.OAuthDevice != nil || c.OAuthWorkload != nil || c.OAuthConfidentialOIDC != nil || c.OAuthPublicOIDC != nil || c.OAuthUserAPIKeyExchange != nil ||
		c.OAuthOrganizationAPIKeyExchange != nil || c.RetainOAuthOrganizationAPIKeyExchangeHistorySchema != "" ||
		c.ProviderDiscovery != nil || c.Passkey != nil && c.Passkey.Standalone != nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_session_access"}
	}
	if selection.EnableHTTP {
		if c.HTTPRate == nil || c.HTTPPasswordSignin == nil {
			return StoreSet{}, identity.InvalidInputError{Field: "reference_http_oauth_session_access"}
		}
		rate := *c.HTTPRate
		rate.AtomicAdmission = true
		c.HTTPRate = &rate
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oauthSessionAccess: &selection})
}

func (s *storeState) composeOAuthSessionAccess(c StoreConfiguration, d ReferenceDependencies, sessions *sessionState, organizations *organizationState, p *OAuthSessionAccessConfiguration, membership *OAuthMembershipSessionAccessConfiguration) (*oauthSessionAccessState, error) {
	if p == nil {
		return nil, nil
	}
	if err := validateOAuthMembershipSessionAccess(c, organizations, membership); err != nil {
		return nil, err
	}
	invalid := func(part string) error {
		return identity.InvalidInputError{Field: "reference_oauth_session_access_" + part}
	}
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil || sessions == nil || c.PasswordSignin.MFA != nil || len(c.Session.CSRFKeys) == 0 || p.Access.Signing == nil ||
		!slices.Contains(c.OTP.BootstrapTenantIDs, p.TenantID) || s.tenants[string(p.TenantID)] == nil ||
		!sameReferenceOAuthAdmission(p.Coordinator, p.RequestKeys, c.OTP.RequestKeys.Policy) {
		return nil, invalid("graph")
	}
	selected := c.Session.Native
	if d.PostgreSQL.Raw().Config().ConnConfig.RuntimeParams["search_path"] != "public" ||
		slices.Contains([]string{"public", "audit", "identity", "identity_password", s.config.Schema, selected.Execution.Repository.Schema, c.OTP.Store.Schema, c.OTP.Store.PreAuth.Schema}, p.Schema) {
		return nil, invalid("schema")
	}
	protocol, err := p.Protocol.Validated()
	if err != nil || !validReferenceSessionAccessProtocol(protocol, c.OTP.Timeout) ||
		p.ProofIssuer.Crypto.Issuer != protocol.Issuer.String() || p.ProofIssuer.RetainEmailVerificationTargets {
		return nil, invalid("protocol")
	}
	client := protocol.Clients[0]
	counters := p.Counters
	if counters.Schema != s.config.Schema || counters.PolicyVersion != p.RequestKeys.Policy.PolicyVersion || !counters.EnforceLockouts ||
		counters.CommandCounters == nil || counters.LockoutMutations != nil || counters.RetainCounterKeyVersions ||
		counters.UseIssuer != nil || counters.UseCounters != nil || len(counters.CaptchaCustody) != 0 {
		return nil, invalid("counters")
	}
	counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: counters.CommandCounters.Policy, Keys: s.keys}
	if _, ok := selected.Execution.Clock.(clock.System); !ok {
		return nil, invalid("clock")
	}
	selected.Validation.Clock = selected.Execution.Clock
	profile := sessionpg.SessionServiceConfig{Repository: selected.Execution.Repository, Profile: sessionpg.IdentifierAdmissionConfig(selected.Execution.Profile), Validation: selected.Validation}
	store, err := oauthpg.NewStore(d.PostgreSQL, oauthpg.Config{
		Schema: p.Schema, Protocol: protocol, Session: profile, CSRFKeys: c.Session.CSRFKeys,
		TokenKeys: p.TokenKeys, ActiveTokenKeyVersion: p.ActiveTokenKeyVersion, IntentKey: p.IntentKey,
		ActiveEnvelopeKeyID: p.ActiveEnvelopeKeyID, Coordinator: p.Coordinator, RequestKeys: p.RequestKeys,
		PolicyID: p.PolicyID, Counters: counters, ConsentManagement: true,
		AccessSubjectKey: p.AccessSubjectKey, AccessSubjectSource: keyedAccessSubject(p.AccessSubjectKey, p.IntentKey, p.TokenKeys),
	}, keys)
	if err != nil {
		return nil, invalid("store")
	}
	primary, err := sessionpg.NewSessionService(d.PostgreSQL, profile)
	if err != nil {
		return nil, invalid("primary_session")
	}
	core, err := oauth.NewService(protocol, oauth.Dependencies{Store: store, Sessions: primary})
	if err != nil {
		return nil, invalid("consent")
	}
	issuer, err := issuerpg.NewIssuer(p.ProofIssuer)
	if err != nil {
		return nil, invalid("proof_issuer")
	}
	codec, err := issuerpg.NewIssuancePreparationCodec(issuer, p.ProofPreparation)
	if err != nil {
		return nil, invalid("proof_preparation")
	}
	proofConfig := oauthpg.SessionAccessProofConfig{
		Capabilities: issuer, Preparation: codec, ProofAudience: p.ProofIssuer.Audience,
		ClientID: client.ID, Resource: client.Resource, Scopes: client.Scopes, Lifetime: p.ProofLifetime,
	}
	var proofs *oauthpg.SessionAccessProofService
	if membership != nil {
		proofs, err = oauthpg.NewHumanMembershipSessionAccessProofService(store, proofConfig, membership.OrganizationID)
	} else {
		proofs, err = oauthpg.NewSessionAccessProofService(store, proofConfig)
	}
	if err != nil {
		return nil, invalid("proof_policy")
	}
	access, err := oauthpg.NewSessionAccessService(proofs, p.Access)
	if err != nil {
		return nil, invalid("issuance")
	}
	scope, err := oauth.NewScopeCatalog(client.Scopes)
	if err != nil {
		return nil, invalid("scopes")
	}
	verification := oauth.ResourceVerificationConfig{
		Issuer: protocol.Issuer, Environment: protocol.Environment, TenantID: p.TenantID, ClientID: client.ID,
		ClientVersion: client.Version, Resource: client.Resource, Scopes: scope, MaximumDuration: protocol.MaximumDuration,
		Cache: p.ResourceCache, Clock: protocol.Clock,
	}
	var verify *oauth.ResourceVerifier
	var membershipVerify *oauth.HumanMembershipResourceVerifier
	if membership != nil {
		membershipVerify, err = newOAuthMembershipSessionAccessVerifier(access, verification, membership.OrganizationID)
	} else {
		verify, err = oauthpg.NewSessionAccessResourceVerifier(access, verification)
	}
	if err != nil {
		return nil, invalid("verifier")
	}
	signing, err := oauth.NewSigningService(p.Access.Signing, store)
	if err != nil {
		return nil, invalid("signing")
	}
	result := &oauthSessionAccessState{tenant: p.TenantID, schema: p.Schema, issuer: protocol.Issuer, client: client.ID,
		clock: protocol.Clock, maximum: protocol.MaximumDuration, cookie: selected.Cookie,
		core: core, signing: signing, proofs: proofs, access: access, verify: verify, membershipVerify: membershipVerify}
	if p.EnableHTTP {
		result.rate, err = identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
			Shared: s.httpRate.backend, Namespace: c.HTTPRate.Namespace, Key: c.HTTPRate.IdentifierKey,
			Now: protocol.Clock.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
		})
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_http_oauth_session_access"}
		}
	}
	return result, nil
}

func validReferenceSessionAccessProtocol(p oauth.Config, graphBudget time.Duration) bool {
	if _, ok := p.Clock.(clock.System); !ok || p.MaximumDuration > graphBudget || len(p.Clients) != 1 ||
		len(p.OIDCScopes.Scopes()) != 0 || len(p.SectorRegistrations) != 0 || p.ManagedClients != nil || p.Discovery.Enabled ||
		p.WorkloadExchange != nil || p.HumanCodeExchange != nil || p.APIKeyExchange != nil || p.OwningClientIntrospection {
		return false
	}
	client := p.Clients[0]
	return client.Public && client.AuthenticationMethod == "none" && client.Workload == nil &&
		!client.DeviceAuthorization && client.SubjectRegistration == nil && client.Resource == p.Resource
}

func (s *oauthSessionAccessState) close() {
	if s != nil && s.rate != nil {
		_ = s.rate.Close()
	}
}

// OAuthSessionAccess is a lifetime-bound handle to the selected native consent,
// signing and resource-verification operations. It exposes no token port.
type OAuthSessionAccess struct{ state *storeState }

// OAuthSessionAccess returns the in-process host operations for this profile.
// Calls require initialized, live stores; an unselected profile is unavailable.
func (f FeatureSet) OAuthSessionAccess() (OAuthSessionAccess, error) {
	if f.state == nil || f.state.features == nil || f.state.features.oauthSessionAccess == nil {
		return OAuthSessionAccess{}, identity.UnavailableError{}
	}
	return OAuthSessionAccess{state: f.state}, nil
}

func (a OAuthSessionAccess) enter(ctx context.Context) (context.Context, func(), *oauthSessionAccessState, error) {
	if a.state == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	return work, done, a.state.features.oauthSessionAccess, nil
}

// InstallSigningKey installs the operator-supplied key in the selected native
// signing lifecycle without activating it.
func (a OAuthSessionAccess) InstallSigningKey(ctx context.Context, kid string, key *ecdsa.PrivateKey) error {
	work, done, n, err := a.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	return n.signing.Install(work, kid, key)
}

// PublishSigningKeys makes the configured public keys available through the
// native lifecycle. The trusted host receives only public key material;
// this call does not expose a JWKS endpoint or activate a key.
func (a OAuthSessionAccess) PublishSigningKeys(ctx context.Context) ([]oauth.PublicSigningKey, error) {
	work, done, n, err := a.enter(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	return n.signing.PublicKeys(work)
}

// ActivateSigningKey selects the previously published native signing key.
func (a OAuthSessionAccess) ActivateSigningKey(ctx context.Context, kid string) error {
	work, done, n, err := a.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	return n.signing.Activate(work, kid)
}

// Authorize opens the native PKCE consent interaction for the configured client.
func (a OAuthSessionAccess) Authorize(ctx context.Context, r oauth.AuthorizeRequest) (oauth.AuthorizeResult, error) {
	work, done, n, err := a.enter(ctx)
	if err != nil {
		return oauth.AuthorizeResult{}, err
	}
	defer done()
	if r.TenantID != n.tenant || r.Request.ClientID != n.client {
		return oauth.AuthorizeResult{}, oauth.ErrAccessDenied
	}
	return n.core.Authorize(work, r)
}

// Continue completes the original interaction with current native session,
// synchronizer and client authority. It is not exposed by the preparation route.
func (a OAuthSessionAccess) Continue(ctx context.Context, r oauth.ContinueRequest) (oauth.AuthorizeResult, error) {
	work, done, n, err := a.enter(ctx)
	if err != nil {
		return oauth.AuthorizeResult{}, err
	}
	defer done()
	if r.TenantID != n.tenant || r.ClientID != n.client {
		return oauth.AuthorizeResult{}, oauth.ErrAccessDenied
	}
	return n.core.Continue(work, r)
}

// ConsentList reads current approvals for the original session's subject.
func (a OAuthSessionAccess) ConsentList(ctx context.Context, r oauth.ConsentListRequest) (oauth.ConsentListResult, error) {
	work, done, n, err := a.enter(ctx)
	if err != nil {
		return oauth.ConsentListResult{}, err
	}
	defer done()
	if r.Consent.Input().TenantID != n.tenant {
		return oauth.ConsentListResult{}, oauth.ErrAccessDenied
	}
	return n.core.ConsentList(work, r)
}

// ConsentDelete withdraws the exact original native consent after a current
// session and original synchronizer check.
func (a OAuthSessionAccess) ConsentDelete(ctx context.Context, r oauth.ConsentDeleteRequest) (oauth.ConsentDeleteResult, error) {
	work, done, n, err := a.enter(ctx)
	if err != nil {
		return oauth.ConsentDeleteResult{}, err
	}
	defer done()
	if r.Consent.Input().TenantID != n.tenant {
		return oauth.ConsentDeleteResult{}, oauth.ErrAccessDenied
	}
	return n.core.ConsentDelete(work, r)
}

// Verify authenticates the private access token for the exact caller-required
// scope against native issuer and lifecycle state. It does not authorize an
// application's business operation.
func (a OAuthSessionAccess) Verify(ctx context.Context, r oauth.ResourceVerifyRequest) (oauth.ResourcePrincipal, error) {
	work, done, n, err := a.enter(ctx)
	if err != nil {
		return oauth.ResourcePrincipal{}, err
	}
	defer done()
	if n.verify == nil {
		return oauth.ResourcePrincipal{}, identity.UnavailableError{}
	}
	return n.verify.Verify(work, r)
}
