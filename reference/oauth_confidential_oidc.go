package reference

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauthserver"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// OAuthConfidentialOIDCConfiguration selects the native managed Basic issuer
// over the primary password-session and durable admission graph. ComposeStores
// selects the default public subject and openid only. The native protocol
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
	// accessCustody guards readiness of JWT access; nil for opaque access.
	accessCustody      *accessSigningCustody
	core               *oauth.Service
	provider           *oidc.Service
	signing            *oauth.SigningService
	issuer             oauth.Issuer
	tenant             identity.TenantID
	schema             string
	sessionSchema      string
	cookie             session.CookiePolicy
	maximum            time.Duration
	transport          *HTTPOAuthConfidentialOIDCConfiguration
	rateBudget         time.Duration
	logout             *oauthConfidentialOIDCLogoutState
	pairwise           *oauthConfidentialOIDCPairwiseState
	claims             confidentialOIDCClaims
	clientReads        *oauthConfidentialOIDCClientReadState
	clientMutations    *oauthOIDCClientMutationsState
	clientRotation     *oauthOIDCClientRotationState
	publicClientRead   *session.SessionService
	discovery          bool
	resourceVerifier   *oauth.ResourceVerifier
	consentReads       *session.SessionService
	consentRate        *identityhttp.KeyedSecretRateLimiter
	consentDelete      bool
	consentUpdate      bool
	public             bool
	silent             bool
	fresh              bool
	selectedMaximumAge bool
	accountSelection   *oauthhttp.AccountSelectionAuthorizationConfig
	humanExchange      bool
	registration       *oauthDynamicRegistrationState
	prelogin           *oauthAuthorizationPreloginState
	publicRate         *identityhttp.SafeRateLimiter
}

type oauthConfidentialOIDCClientReadState struct {
	owner    oauth.Owner
	sessions *session.SessionService
}

type confidentialOIDCClaims uint8

const (
	confidentialOIDCSubjectOnly confidentialOIDCClaims = iota
	confidentialOIDCEmail
	confidentialOIDCName
	confidentialOIDCPhone
)

// OAuthConfidentialOIDCLogoutConfiguration selects the original readable Lax
// synchronizer cookie and local encryption key for browser-only carriage.
// The continuation does not authenticate a browser or renew native evidence.
type OAuthConfidentialOIDCLogoutConfiguration struct {
	CSRFCookie               session.CSRFCookiePolicy
	ContinuationKeyReference string
}

// OAuthPublicOIDCLogoutConfiguration selects the same host-only readable Lax
// synchronizer and retained continuation key for the explicitly selected managed
// public issuer. It does not enable logout on the default public profile.
type OAuthPublicOIDCLogoutConfiguration = OAuthConfidentialOIDCLogoutConfiguration

func (OAuthConfidentialOIDCLogoutConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.OAuthConfidentialOIDCLogoutConfiguration(redacted)"))
}
func (OAuthConfidentialOIDCLogoutConfiguration) MarshalJSON() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}
func (OAuthConfidentialOIDCLogoutConfiguration) MarshalText() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

type oauthConfidentialOIDCLogoutState struct {
	config   OAuthConfidentialOIDCLogoutConfiguration
	envelope *envelope.Service
}

// ComposeStoresWithOAuthConfidentialOIDCLogout opts into managed Basic browser
// RP logout on the selected HTTPS issuer and ordinary password sign-in graph.
// Apply the selected native migrations before enabling traffic. The selected
// continuation key must be retained for at least the two-minute handoff window.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthConfidentialOIDCLogout(c StoreConfiguration, d ReferenceDependencies, selection OAuthConfidentialOIDCLogoutConfiguration) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil || c.HTTPOAuthConfidentialOIDC == nil || c.HTTPPasswordSignin == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_logout"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcLogout: &selection})
}

// ComposeStoresWithOAuthPublicOIDCLogout explicitly selects RP-initiated logout
// for the managed public openid issuer and ordinary password sign-in graph.
// Managed public clients remain secretless. Arrival only selects issuer-local
// confirmation; the original session and grants terminate through native logout
// after explicit confirmation. Apply the public issuer, appended logout and shared
// session migrations before traffic. Retain the selected continuation key for at
// least the two-minute handoff window. HTTP is independently selected; default
// public composition is unchanged.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPublicOIDCLogout(c StoreConfiguration, d ReferenceDependencies, selection OAuthPublicOIDCLogoutConfiguration) (StoreSet, error) {
	if c.OAuthPublicOIDC == nil || c.OAuthConfidentialOIDC != nil || c.HTTPOAuthConfidentialOIDC != nil || (c.HTTPOAuthPublicOIDC != nil && c.HTTPPasswordSignin == nil) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_public_oidc_logout"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcLogout: &selection})
}

// ComposeStoresWithOAuthConfidentialOIDCHumanExchange explicitly selects native
// restricted exchange for configured Basic human clients on the existing managed
// default-subject openid issuer. Protocol.HumanCodeExchange, each configured
// Client.HumanCodeExchange, and owning-client introspection must already be
// enabled. Managed registrations retain ordinary code/refresh capability only.
// The native client authority namespace must be distinct from session/workload
// namespaces. Install the selected forward migration under exclusive schema
// access, retire unaware writers, then bootstrap the real configured client
// through the native owner using its actually issued S256 access source before
// enabling exchange traffic. Construction performs no bootstrap or IO. HTTP
// remains independently selected by HTTPOAuthConfidentialOIDC; defaults do not
// select exchange, introspection or the optional migration.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthConfidentialOIDCHumanExchange(c StoreConfiguration, d ReferenceDependencies, clientPolicyNamespace string) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil || c.OAuthPublicOIDC != nil || c.HTTPOAuthPublicOIDC != nil || clientPolicyNamespace == "" ||
		c.OAuthConfidentialOIDC.Protocol.HumanCodeExchange == nil || !c.OAuthConfidentialOIDC.Protocol.OwningClientIntrospection ||
		c.HTTPOAuthConfidentialOIDC != nil && c.HTTPPasswordSignin == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_human_exchange"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcHumanExchangeClientNamespace: clientPolicyNamespace})
}

// ComposeStoresWithOAuthConfidentialOIDCEmail selects the managed Basic issuer
// with default subjects and the exact openid/email catalog and confidential
// scope ceiling. Email comes only from the current native identifier owner
// on a consented UserInfo read. Apply the existing issuer history before use;
// HTTP remains opt-in and this does not select pairwise subjects or logout.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthConfidentialOIDCEmail(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_email"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcEmail: true})
}

// ComposeStoresWithOAuthConfidentialOIDCProfile selects the managed Basic
// issuer with default subjects and exactly openid and profile. Selection must
// identify the exact installed native identity schema used to read the current
// display name. Only a consented UserInfo read can return the optional name.
// Apply the existing issuer history; HTTP remains opt-in.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthConfidentialOIDCProfile(c StoreConfiguration, d ReferenceDependencies, selection oauthpg.ProfileUserInfoConfig) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_profile"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcProfile: &selection})
}

// ComposeStoresWithOAuthConfidentialOIDCClientReads adds private managed-client
// detail and list routes to the selected confidential HTTPS issuer. Reads use
// its configured owner, current primary password session and shared admission
// policy. This selects no management mutations, public metadata, or new history.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthConfidentialOIDCClientReads(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil || c.HTTPOAuthConfidentialOIDC == nil || c.OAuthPublicOIDC != nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_client_reads"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcClientReads: true})
}

// ComposeStoresWithOAuthOIDCAuthenticatedPublicClientRead adds a read-only
// client identifier/class projection to the selected managed Basic or public
// HTTPS issuer. Reads borrow its current primary password-session authority and
// shared admission policy, without requiring management permission. The default
// composition, private client metadata, mutations and migration plan are unchanged.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthOIDCAuthenticatedPublicClientRead(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	confidential := c.OAuthConfidentialOIDC != nil && c.HTTPOAuthConfidentialOIDC != nil && c.OAuthPublicOIDC == nil
	public := c.OAuthPublicOIDC != nil && c.HTTPOAuthPublicOIDC != nil && c.OAuthConfidentialOIDC == nil
	if !confidential && !public {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_oidc_authenticated_public_client_read"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcAuthenticatedPublicClientRead: true})
}

// ComposeStoresWithOAuthServerDiscovery adds RFC 8414 authorization-server
// metadata at /.well-known/oauth-authorization-server to the selected managed
// Basic or public HTTPS issuer. It serves the native discovery projection,
// which must describe exactly the issuer's mounted protocol routes, under the
// shared safe-read admission. Other routes and the migration plan are unchanged.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServer).
func ComposeStoresWithOAuthServerDiscovery(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	confidential := c.OAuthConfidentialOIDC != nil && c.HTTPOAuthConfidentialOIDC != nil && c.OAuthPublicOIDC == nil
	public := c.OAuthPublicOIDC != nil && c.HTTPOAuthPublicOIDC != nil && c.OAuthConfidentialOIDC == nil
	if !confidential && !public {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_server_discovery"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oauthServerDiscovery: true})
}

// OAuthResourceVerificationConfiguration selects the single configured Basic
// human code client whose opaque access tokens this Reference origin accepts
// as a protected resource. ClientID and ClientVersion must name a configured
// non-public client_secret_basic client; public and managed clients are
// refused at composition. Scopes is the OAuth-only subset the resource
// enforces and publishes. The resource and issuer are the protocol values.
type OAuthResourceVerificationConfiguration struct {
	ClientID      string
	ClientVersion uint64
	TenantID      identity.TenantID
	Scopes        oauth.ScopeCatalog
}

// ComposeStoresWithOAuthResourceVerification composes the human code exchange
// issuer of ComposeStoresWithOAuthConfidentialOIDCHumanExchange, whose
// OAuth-only browser code flow issues the resource's access tokens, plus native
// access verification for one configured human code client. The protocol
// resource must be the issuer origin itself. It serves RFC 9728 metadata from
// that same verifier at /.well-known/oauth-protected-resource when the issuer's
// HTTP is selected, and exposes FeatureSet.VerifyOAuthResourceAccess for
// in-process resource reads. Other routes and the migration plan are unchanged.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthResourceVerification(c StoreConfiguration, d ReferenceDependencies, clientPolicyNamespace string, selection OAuthResourceVerificationConfiguration) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil || c.OAuthPublicOIDC != nil || c.HTTPOAuthPublicOIDC != nil || clientPolicyNamespace == "" ||
		c.OAuthConfidentialOIDC.Protocol.HumanCodeExchange == nil || !c.OAuthConfidentialOIDC.Protocol.OwningClientIntrospection ||
		c.HTTPOAuthConfidentialOIDC != nil && c.HTTPPasswordSignin == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_resource_verification"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcHumanExchangeClientNamespace: clientPolicyNamespace, oauthResourceVerification: &selection})
}

// VerifyOAuthResourceAccess verifies opaque access against the fixed native
// resource policy and current token, consent, subject and client owners. The
// principal is scope-bound; call RequireScope before each protected read.
// Graph close cancels verification; independent calls are concurrency-safe.
func (f FeatureSet) VerifyOAuthResourceAccess(ctx context.Context, req oauth.ResourceVerifyRequest) (oauth.ResourcePrincipal, error) {
	work, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return oauth.ResourcePrincipal{}, err
	}
	defer done()
	n := f.state.features.oauthConfidentialOIDC
	if n == nil || n.resourceVerifier == nil {
		return oauth.ResourcePrincipal{}, identity.UnavailableError{}
	}
	return n.resourceVerifier.Verify(work, req)
}

// ComposeStoresWithOAuthConfidentialOIDCConsentReads adds own-consent list and
// point reads to the selected default-subject openid managed Basic HTTPS
// issuer. The exact cookie and primary session owner are shared with the
// existing issuer. No mutation, discovery, or migration history is added.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthConfidentialOIDCConsentReads(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil || c.HTTPOAuthConfidentialOIDC == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_consent_reads"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcConsentReads: true})
}

// ComposeStoresWithOAuthConfidentialOIDCConsentDelete selects own-consent list,
// point read and withdrawal for the default-subject openid managed Basic HTTPS
// issuer. Withdrawal uses the original authenticated session and synchronizer.
// Apply the existing issuer history and the selected shared atomic rate history.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthConfidentialOIDCConsentDelete(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil || c.HTTPOAuthConfidentialOIDC == nil || c.HTTPRate == nil || c.HTTPPasswordSignin == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_consent_delete"}
	}
	rate := *c.HTTPRate
	rate.AtomicAdmission = true
	c.HTTPRate = &rate
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcConsentReads: true, oidcConsentDelete: true})
}

// ComposeStoresWithOAuthConfidentialOIDCConsentUpdate selects own-consent
// reads and keyed scope narrowing on the default-subject openid/email managed
// Basic HTTPS issuer. Apply the existing issuer and shared atomic rate history.
// Consent withdrawal, claim/audience edits, and other issuer profiles are not
// selected. The native consent owner validates the exact client and resource.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthConfidentialOIDCConsentUpdate(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil || c.HTTPOAuthConfidentialOIDC == nil || c.HTTPRate == nil || c.HTTPPasswordSignin == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_consent_update"}
	}
	rate := *c.HTTPRate
	rate.AtomicAdmission = true
	c.HTTPRate = &rate
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcEmail: true, oidcConsentReads: true, oidcConsentUpdate: true})
}

func (s *storeState) composeOAuthConfidentialOIDC(c StoreConfiguration, d ReferenceDependencies, sessions *sessionState, profiles referenceWorkflowProfiles, adminCandidates []*organizationhttp.AdminRateLimiter) (*oauthConfidentialOIDCState, error) {
	p := c.OAuthConfidentialOIDC
	httpConfig := c.HTTPOAuthConfidentialOIDC
	invalid := identity.InvalidInputError{Field: "reference_oauth_confidential_oidc"}
	public := c.OAuthPublicOIDC != nil
	if profiles.oidcPairwiseAccountSelection && (public || profiles.oidcPairwise == nil || profiles.oidcAccountSelection || profiles.oidcLogout != nil || profiles.oidcProfile != nil || profiles.oidcEmail || profiles.oidcPhone || profiles.oidcPublicFresh || profiles.oidcPublicSilent != 0 || sessions == nil || sessions.accountSets == nil) {
		return nil, identity.InvalidInputError{Field: "reference_oauth_pairwise_account_selection"}
	}
	if profiles.oidcAccountSelection && (!public || profiles.oidcPublicEmail || profiles.oidcProfile != nil || profiles.oidcLogout != nil || profiles.oidcPairwise != nil || profiles.oidcEmail || profiles.oidcPhone || sessions == nil || sessions.accountSets == nil ||
		c.HTTPOAuthPublicOIDC != nil && (c.HTTPPreAuth == nil || c.HTTPPreAuth.AccountSetBootstrapKey == nil)) {
		return nil, identity.InvalidInputError{Field: "reference_oauth_public_oidc_account_selection"}
	}
	if profiles.oidcPublicEmail && (!public || profiles.oidcProfile != nil || profiles.oidcLogout != nil || profiles.oidcPublicSilent != 0 || profiles.oidcPublicFresh) {
		return nil, identity.InvalidInputError{Field: "reference_oauth_public_oidc_email"}
	}
	if public && profiles.oidcProfile != nil && (profiles.oidcLogout != nil || profiles.oidcPublicSilent != 0 || profiles.oidcPublicFresh) {
		return nil, identity.InvalidInputError{Field: "reference_oauth_public_oidc_profile"}
	}
	if public {
		owned := OAuthConfidentialOIDCConfiguration(*c.OAuthPublicOIDC)
		p = &owned
		invalid = identity.InvalidInputError{Field: "reference_oauth_public_oidc"}
		if c.HTTPOAuthPublicOIDC != nil {
			ownedHTTP := HTTPOAuthConfidentialOIDCConfiguration(*c.HTTPOAuthPublicOIDC)
			httpConfig = &ownedHTTP
		}
		if profiles.oidcEmail || profiles.oidcClientReads ||
			profiles.oidcConsentReads || profiles.oidcConsentDelete || profiles.oidcConsentUpdate || profiles.oidcClientRotation {
			return nil, invalid
		}
	}
	if p == nil {
		return nil, nil
	}
	keys, keyringOK := d.EnvelopeKeys.(*keyring.Provider)
	if !keyringOK || keys == nil || sessions == nil || len(c.Session.CSRFKeys) == 0 || p.SigningAuthority == nil {
		return nil, invalid
	}
	if d.PostgreSQL.Raw().Config().ConnConfig.RuntimeParams["search_path"] != "public" ||
		slices.Contains([]string{"public", "audit", "identity", "identity_password", s.config.Schema, c.Session.Native.Execution.Repository.Schema, c.OTP.Store.Schema, c.OTP.Store.PreAuth.Schema}, p.Schema) {
		return nil, invalid
	}
	selected := c.Session.Native
	mainCookie, err := selected.Cookie.DeletionAttributes()
	if err != nil {
		return nil, invalid
	}
	var logout *oauthConfidentialOIDCLogoutState
	if logoutConfig := profiles.oidcLogout; logoutConfig != nil {
		syncCookie, err := logoutConfig.CSRFCookie.DeletionAttributes()
		if err != nil || mainCookie.Name == syncCookie.Name || mainCookie.SameSite != http.SameSiteLaxMode || syncCookie.SameSite != http.SameSiteLaxMode ||
			logoutConfig.ContinuationKeyReference == "" || len(logoutConfig.ContinuationKeyReference) > 256 {
			return nil, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_logout"}
		}
		codec, err := envelope.NewService(keys)
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_logout"}
		}
		logout = &oauthConfidentialOIDCLogoutState{config: *logoutConfig, envelope: codec}
	}
	protocol, err := p.Protocol.Validated()
	mutations := profiles.oidcClientMutations
	if profiles.oidcClientCreate != nil {
		if mutations != nil {
			return nil, invalid
		}
		mutations = &OAuthOIDCClientMutationsConfiguration{
			OAuthOIDCClientCreateConfiguration: *profiles.oidcClientCreate,
			Create:                             true,
		}
	}
	updateSelected := mutations != nil && mutations.Update
	pairwiseSelected := profiles.oidcPairwise != nil
	claims := confidentialOIDCSubjectOnly
	switch {
	case profiles.oidcPhone && (public || profiles.oidcEmail || profiles.oidcProfile != nil):
		return nil, invalid
	case profiles.oidcPhone:
		claims = confidentialOIDCPhone
	case profiles.oidcEmail && profiles.oidcProfile != nil:
		return nil, invalid
	case profiles.oidcEmail || profiles.oidcPublicEmail:
		claims = confidentialOIDCEmail
	case profiles.oidcProfile != nil:
		claims = confidentialOIDCName
	}
	if err != nil || logout != nil && claims != confidentialOIDCSubjectOnly {
		return nil, invalid
	}
	if public {
		if !validReferencePublicOIDCProtocol(protocol, c.OTP.Timeout, logout != nil, claims, updateSelected, profiles.oauthDynamicRegistration != nil, pairwiseSelected) {
			return nil, invalid
		}
	} else if !validReferenceConfidentialOIDCProtocol(protocol, c.OTP.Timeout, pairwiseSelected, claims, profiles.oidcHumanExchangeClientNamespace != "", updateSelected) {
		return nil, invalid
	}
	var pairwise *oauthConfidentialOIDCPairwiseState
	if pairwiseSelected {
		pairwise, err = composeOAuthConfidentialOIDCPairwise(*profiles.oidcPairwise, protocol, keys, public)
		if err != nil {
			return nil, err
		}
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
	postgresConfig := oauthpg.Config{
		Schema: p.Schema, Protocol: protocol, Session: profile, CSRFKeys: c.Session.CSRFKeys,
		TokenKeys: p.TokenKeys, ActiveTokenKeyVersion: p.ActiveTokenKeyVersion, IntentKey: p.IntentKey,
		ActiveEnvelopeKeyID: p.ActiveEnvelopeKeyID, Coordinator: p.Coordinator, RequestKeys: p.RequestKeys,
		PolicyID: p.PolicyID, Counters: counters, ConsentManagement: true,
		ClientSecretRotation: !public || updateSelected, ClientMetadataUpdates: updateSelected, PublicClients: public, RPInitiatedLogout: logout != nil,
		ConsentNarrowing: profiles.oidcConsentUpdate, ConsentReuseTTL: profiles.oidcPublicSilent,
		HumanCodeExchangeClientNamespace: profiles.oidcHumanExchangeClientNamespace,
		// The OIDC child is always composed, so every external sub is its
		// projection: the ID token sub, never a keyed or raw value.
		AccessSubjectSource: oauthpg.AccessSubjectProjected,
	}
	jwtAccess := protocol.AccessFormat == oauth.AccessFormatJWT
	if jwtAccess {
		// JWT access signs with the issuer's one authority, the same one the
		// OIDC child and its JWKS route use, and needs that route served.
		if httpConfig == nil || protocol.Discovery.JWKSURI != protocol.Issuer.String()+"/.well-known/jwks.json" ||
			p.SigningAuthority.MaximumTTL() < protocol.AccessTTL {
			return nil, invalid
		}
		postgresConfig.AccessSigning = p.SigningAuthority
	}
	newIssuerStore := oauthpg.NewBearerUserInfoStore
	if profiles.oidcPublicEmail {
		newIssuerStore = oauthpg.NewPublicEmailBearerUserInfoStore
	} else if public && claims == confidentialOIDCName {
		newIssuerStore = oauthpg.NewPublicProfileBearerUserInfoStore
		postgresConfig.ProfileUserInfo = profiles.oidcProfile
	} else if public && pairwise != nil {
		newIssuerStore = oauthpg.NewPublicPairwiseBearerUserInfoStore
	} else if public {
		newIssuerStore = oauthpg.NewPublicBearerUserInfoStore
	} else if pairwise != nil {
		newIssuerStore = oauthpg.NewPairwiseBearerUserInfoStore
	} else if claims == confidentialOIDCEmail {
		newIssuerStore = oauthpg.NewEmailBearerUserInfoStore
	} else if claims == confidentialOIDCPhone {
		newIssuerStore = oauthpg.NewPhoneBearerUserInfoStore
	} else if claims == confidentialOIDCName {
		newIssuerStore = oauthpg.NewProfileBearerUserInfoStore
		postgresConfig.ProfileUserInfo = profiles.oidcProfile
	}
	store, err := newIssuerStore(d.PostgreSQL, postgresConfig, keys)
	if profiles.oidcAuthorizationPrelogin != nil {
		store, err = oauthpg.NewPublicBearerUserInfoAuthorizationPreloginStore(d.PostgreSQL, postgresConfig, keys, *profiles.oidcAuthorizationPrelogin)
	} else if profiles.oidcAccountSelection {
		store, err = oauthpg.NewPublicAccountSelectionBearerUserInfoStore(d.PostgreSQL, postgresConfig, keys, sessions.accountSets)
		if profiles.oidcSelectedImmediateFreshness {
			store, err = oauthpg.NewPublicFreshAccountSelectionBearerUserInfoStore(d.PostgreSQL, postgresConfig, keys, sessions.accountSets)
		}
		if profiles.oidcSelectedMaximumAge {
			store, err = oauthpg.NewPublicMaxAgeAccountSelectionBearerUserInfoStore(d.PostgreSQL, postgresConfig, keys, sessions.accountSets)
		}
	} else if profiles.oidcPairwiseAccountSelection {
		store, err = oauthpg.NewPairwiseAccountSelectionBearerUserInfoStore(d.PostgreSQL, postgresConfig, keys, sessions.accountSets)
		if profiles.oidcSelectedMaximumAge {
			store, err = oauthpg.NewPairwiseMaxAgeAccountSelectionBearerUserInfoStore(d.PostgreSQL, postgresConfig, keys, sessions.accountSets)
		} else if profiles.oidcSelectedImmediateFreshness {
			store, err = oauthpg.NewPairwiseFreshAccountSelectionBearerUserInfoStore(d.PostgreSQL, postgresConfig, keys, sessions.accountSets)
		}
	}
	if err != nil {
		if public {
			return nil, identity.InvalidInputError{Field: "reference_oauth_public_oidc_store"}
		}
		return nil, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_store"}
	}
	primary, err := issuerBrowserSessions(c, d, profile)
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
	providerConfig := oidc.Config{Issuer: protocol.Issuer, JWKSURI: issuer + "/.well-known/jwks.json",
		UserInfoEndpoint: issuer + "/oauth2/userinfo", Signing: signing, SubjectKey: p.SubjectKey,
		Clock: protocol.Clock, MaximumDuration: protocol.MaximumDuration,
		EmailUserInfo: claims == confidentialOIDCEmail, ProfileUserInfo: claims == confidentialOIDCName, PhoneUserInfo: claims == confidentialOIDCPhone}
	if pairwise != nil {
		providerConfig.SubjectPolicy = pairwise.policy
		pairwise.store = store
	}
	if logout != nil {
		providerConfig.EndSessionEndpoint, providerConfig.SessionCookie = issuer+"/oauth2/end-session", selected.Cookie
	}
	provider, err := oidc.NewService(providerConfig, core)
	if err != nil {
		return nil, invalid
	}
	composed, err := core.WithOIDC(provider)
	if err != nil {
		return nil, invalid
	}
	var accessCustody *accessSigningCustody
	if jwtAccess {
		accessCustody = newAccessSigningCustody(d.PostgreSQL, p.Schema, p.SigningAuthority)
	}
	state := &oauthConfidentialOIDCState{accessCustody: accessCustody, core: composed, provider: provider, signing: signing, issuer: protocol.Issuer,
		tenant: tenant, schema: p.Schema, sessionSchema: selected.Execution.Repository.Schema, cookie: selected.Cookie, maximum: protocol.MaximumDuration,
		logout: logout, pairwise: pairwise, claims: claims, public: public, silent: profiles.oidcPublicSilent > 0, fresh: profiles.oidcPublicFresh,
		selectedMaximumAge: profiles.oidcSelectedMaximumAge,
		accountSelection:   publicOIDCAccountSelectionHTTP(c, profiles.oidcAccountSelection),
		humanExchange:      profiles.oidcHumanExchangeClientNamespace != ""}
	if profiles.oidcAuthorizationPrelogin != nil {
		service, err := oauth.NewAuthorizationPreloginService(composed, signing)
		if err != nil {
			return nil, invalid
		}
		state.prelogin = &oauthAuthorizationPreloginState{service: service, native: store}
	}
	if profiles.oidcPairwiseAccountSelection {
		state.accountSelection = pairwiseAccountSelectionHTTP(c, true)
	}
	if state.accountSelection != nil {
		state.accountSelection.ImmediateFreshness = profiles.oidcSelectedImmediateFreshness
		state.accountSelection.PositiveMaximumAge = profiles.oidcSelectedMaximumAge
	}
	if registration := profiles.oauthDynamicRegistration; registration != nil {
		initial := registration.InitialAccessToken
		state.registration = &oauthDynamicRegistrationState{
			owner: protocol.ManagedClients.Owner,
			check: func(ctx context.Context) error { return store.CheckDynamicRegistrationReadiness(ctx, initial) },
			bootstrap: func(ctx context.Context, expiresAt time.Time) error {
				return store.BootstrapRegistrationToken(ctx, initial, expiresAt)
			},
		}
	}
	if profiles.oidcClientReads {
		state.clientReads = &oauthConfidentialOIDCClientReadState{owner: protocol.ManagedClients.Owner, sessions: primary}
	}
	if profiles.oidcClientRotation {
		if public || httpConfig == nil || c.HTTPPasswordSignin == nil {
			return nil, identity.InvalidInputError{Field: "reference_oauth_oidc_client_rotation"}
		}
		state.clientRotation = &oauthOIDCClientRotationState{owner: protocol.ManagedClients.Owner, sessions: primary}
	}
	if profiles.oidcAuthenticatedPublicClientRead {
		state.publicClientRead = primary
	}
	if profiles.oauthServerDiscovery {
		state.discovery = true
	}
	if selection := profiles.oauthResourceVerification; selection != nil {
		// The protected resource is this Reference origin, so the RFC 9728
		// route it publishes and the audience it enforces are one value.
		// The selected client must be a configured confidential (Basic) client;
		// a public or managed client is refused before the native verifier.
		configured := slices.IndexFunc(protocol.Clients, func(client oauth.Client) bool {
			return client.ID == selection.ClientID && client.Version == selection.ClientVersion && !client.Public && client.AuthenticationMethod == "client_secret_basic"
		}) >= 0
		if public || !configured || profiles.oidcHumanExchangeClientNamespace == "" || protocol.Resource != protocol.Issuer.String() || protocol.MaximumDuration > 5*time.Second {
			return nil, identity.InvalidInputError{Field: "reference_oauth_resource_verification"}
		}
		policy := oauth.ResourceVerificationConfig{Issuer: protocol.Issuer, Environment: protocol.Environment, TenantID: selection.TenantID,
			ClientID: selection.ClientID, ClientVersion: selection.ClientVersion, Resource: protocol.Resource, Scopes: selection.Scopes,
			Clock: protocol.Clock, MaximumDuration: protocol.MaximumDuration}
		state.resourceVerifier, err = oauthpg.NewResourceVerifier(d.PostgreSQL, postgresConfig, keys, policy)
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_oauth_resource_verification"}
		}
	}
	if profiles.oidcConsentReads {
		state.consentReads = primary
	}
	if httpConfig != nil {
		if s.httpRate == nil || c.HTTPRate == nil || httpConfig.Namespace == "" {
			return nil, invalid
		}
		transport := *httpConfig
		state.transport, state.rateBudget = &transport, c.HTTPRate.MaximumDuration
		if public {
			state.publicRate, err = identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
				Shared: s.httpRate.backend, Namespace: transport.Namespace, Now: protocol.Clock.Now, MaximumDuration: state.rateBudget,
				Degraded: transport.Degraded, EmergencyMaximumKeys: transport.EmergencyMaximumKeys,
			})
			if err != nil {
				return nil, invalid
			}
		}
		if profiles.oidcConsentDelete || profiles.oidcConsentUpdate || profiles.oidcClientRotation {
			state.consentRate, err = identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
				Shared: s.httpRate.backend, Namespace: c.HTTPRate.Namespace, Key: c.HTTPRate.IdentifierKey,
				Now: protocol.Clock.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
			})
			if err != nil {
				return nil, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_consent_mutation_rate"}
			}
			state.consentDelete, state.consentUpdate = profiles.oidcConsentDelete, profiles.oidcConsentUpdate
		}
		if selected := mutations; selected != nil {
			admin, ownsAdmin, err := selectReferenceAdminRate(organizationhttp.AdminRateConfig{
				Shared: s.httpRate.backend, Namespace: selected.AdminNamespace, Key: selected.AdminKey, Denied: selected.Denied,
				Now: protocol.Clock.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
			}, adminCandidates)
			if err != nil {
				state.closeHTTPRates()
				if profiles.oidcClientCreate != nil {
					return nil, identity.InvalidInputError{Field: "reference_oauth_oidc_client_create_rate"}
				}
				return nil, identity.InvalidInputError{Field: "reference_oauth_oidc_client_mutations_rate"}
			}
			state.clientMutations = &oauthOIDCClientMutationsState{
				create: selected.Create, update: selected.Update, delete: selected.Delete,
				owner: protocol.ManagedClients.Owner, sessions: primary, admin: admin, ownsAdmin: ownsAdmin,
			}
		}
	}
	return state, nil
}

func validReferenceConfidentialOIDCProtocol(p oauth.Config, graphBudget time.Duration, pairwise bool, claims confidentialOIDCClaims, humanExchange, updateSelected bool) bool {
	m := p.ManagedClients
	oidcScopes := []string{"openid"}
	var confidentialScopes []string
	switch claims {
	case confidentialOIDCEmail:
		oidcScopes = []string{"email", "openid"}
		confidentialScopes = oidcScopes
	case confidentialOIDCName:
		oidcScopes = []string{"openid", "profile"}
		confidentialScopes = oidcScopes
	case confidentialOIDCPhone:
		oidcScopes = []string{"openid", "phone"}
		confidentialScopes = oidcScopes
	}
	if _, ok := p.Clock.(clock.System); !ok || p.MaximumDuration > graphBudget || m == nil || !m.ConfidentialOIDC ||
		!slices.Equal(p.OIDCScopes.Scopes(), oidcScopes) || !slices.Equal(m.ConfidentialOIDCScopes, confidentialScopes) ||
		m.ConfidentialOIDCUpdates != updateSelected || updateSelected && (pairwise || humanExchange) ||
		m.ConfidentialOIDCClaimsUpdates != (updateSelected && claims == confidentialOIDCEmail) ||
		updateSelected && claims != confidentialOIDCSubjectOnly && claims != confidentialOIDCEmail ||
		pairwise && claims != confidentialOIDCSubjectOnly ||
		m.PublicClients || m.DynamicRegistration != nil || m.DeviceAuthorization || len(m.Workloads) != 0 ||
		pairwise != (len(m.PairwiseRegistrations) != 0) || len(p.SectorRegistrations) != 0 ||
		p.WorkloadExchange != nil || p.APIKeyExchange != nil {
		return false
	}
	if humanExchange {
		if p.HumanCodeExchange == nil || !p.OwningClientIntrospection || p.HumanCodeExchange.AllowRefreshIssuedAccess || pairwise || claims != confidentialOIDCSubjectOnly {
			return false
		}
	} else if p.HumanCodeExchange != nil || p.OwningClientIntrospection {
		return false
	}
	issuer := p.Issuer.String()
	if !p.Discovery.Enabled || p.Discovery.AuthorizationEndpoint != issuer+"/oauth2/authorize" ||
		p.Discovery.TokenEndpoint != issuer+"/oauth2/token" || p.Discovery.RevocationEndpoint != issuer+"/oauth2/revoke" {
		return false
	}
	if humanExchange && p.Discovery.IntrospectionEndpoint != issuer+"/oauth2/introspect" {
		return false
	}
	for _, client := range p.Clients {
		if client.Public || client.AuthenticationMethod != "client_secret_basic" || client.Workload != nil ||
			client.DeviceAuthorization || client.SubjectRegistration != nil || slices.Contains(client.Scopes, "openid") ||
			claims == confidentialOIDCEmail && slices.Contains(client.Scopes, "email") || claims == confidentialOIDCName && slices.Contains(client.Scopes, "profile") || claims == confidentialOIDCPhone && slices.Contains(client.Scopes, "phone") {
			return false
		}
		if client.HumanCodeExchange && client.Resource != p.Resource {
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
	if f.state == nil || f.state.features == nil || f.state.features.oauthConfidentialOIDC == nil || f.state.features.oauthConfidentialOIDC.public {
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

// PublishSigningKeys durably publishes every installed key and returns the
// published public keys, as the JWKS route does on read.
func (a OAuthConfidentialOIDCAdministration) PublishSigningKeys(ctx context.Context) ([]oauth.PublicSigningKey, error) {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return nil, err
	}
	defer done()
	return a.state.features.oauthConfidentialOIDC.signing.PublicKeys(work)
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

// issuerBrowserSessions is the one browser session reader every Reference
// OAuth issuer (confidential and public OIDC, and the device flow) hands its
// root service. A password/MFA graph's browsers hold completed TOTP, OTP or
// security-key sessions, so it selects the reader that admits those beside
// single-factor ones; the issuer's store still fences their factor. There is
// no fallback: if that reader cannot be built the issuer is not composed, and
// a session the selected reader refuses is never re-read as single-factor.
func issuerBrowserSessions(c StoreConfiguration, d ReferenceDependencies, profile sessionpg.SessionServiceConfig) (*session.SessionService, error) {
	if c.PasswordSignin.MFA == nil {
		return sessionpg.NewSessionService(d.PostgreSQL, profile)
	}
	admitted := profile.Profile
	return sessionpg.NewSelectedSessionService(d.PostgreSQL, sessionpg.SelectedSessionServiceConfig{
		Repository: profile.Repository, Validation: profile.Validation,
		Admission: sessionpg.SelectedSessionAdmissionConfig{SingleFactor: sessionpg.SingleFactorSessionAdmissionConfig{Verified: &admitted}, MFAPassword: &admitted},
	})
}
