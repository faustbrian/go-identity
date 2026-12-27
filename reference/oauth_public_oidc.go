package reference

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"slices"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

// OAuthPublicOIDCConfiguration selects the managed public, default-subject,
// openid-only browser issuer. The existing configured Basic OAuth client
// remains available without enabling confidential OIDC.
type OAuthPublicOIDCConfiguration OAuthConfidentialOIDCConfiguration

func (OAuthPublicOIDCConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.OAuthPublicOIDCConfiguration(redacted)"))
}

func (OAuthPublicOIDCConfiguration) MarshalJSON() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

func (OAuthPublicOIDCConfiguration) MarshalText() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

// HTTPOAuthPublicOIDCConfiguration separately selects the browser, token,
// revocation and OIDC read routes for the public-aware issuer.
type HTTPOAuthPublicOIDCConfiguration HTTPOAuthConfidentialOIDCConfiguration

// ComposeStoresWithOAuthPublicOIDCEmail selects managed public, secretless,
// default-subject clients with exactly openid and email. Both the OIDC catalog
// and managed public scope ceiling must select that profile. The existing
// native identifier owner supplies the consented current email and its
// verification status on UserInfo reads; narrower openid grants disclose only
// the subject. Apply the existing public issuer history before use. HTTP
// remains opt-in; silent/fresh-authentication modes, logout, consent-management
// routes and additional claims remain unselected.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPublicOIDCEmail(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.OAuthPublicOIDC == nil || c.OAuthConfidentialOIDC != nil || c.HTTPOAuthConfidentialOIDC != nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_public_oidc_email"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcPublicEmail: true})
}

// ComposeStoresWithOAuthPublicOIDCProfile selects managed public, secretless,
// default-subject clients with exactly openid and profile. Selection identifies
// the exact installed native identity schema used to read the current display
// name. Only a consented UserInfo read can return the optional name; narrower
// openid grants disclose only the subject. Apply the existing public issuer
// history before use. HTTP remains opt-in; additional claims, silent/fresh
// authentication, logout and consent-management routes remain unselected.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPublicOIDCProfile(c StoreConfiguration, d ReferenceDependencies, selection oauthpg.ProfileUserInfoConfig) (StoreSet, error) {
	if c.OAuthPublicOIDC == nil || c.OAuthConfidentialOIDC != nil || c.HTTPOAuthConfidentialOIDC != nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_public_oidc_profile"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcProfile: &selection})
}

// OAuthPublicOIDCSilentConfiguration selects reuse of the original explicit
// approval for a bounded lifetime. It never renews approval on silent sign-in.
type OAuthPublicOIDCSilentConfiguration struct {
	ConsentReuseTTL time.Duration
}

// OAuthPublicOIDCBrowserConfiguration selects optional browser behavior in
// addition to explicit consent. FreshAuthentication adds prompt=login; a
// positive ConsentReuseTTL independently adds prompt=none.
type OAuthPublicOIDCBrowserConfiguration struct {
	FreshAuthentication bool
	ConsentReuseTTL     time.Duration
}

// ComposeStoresWithOAuthPublicOIDCBrowser selects the requested prompt options
// for the managed public openid issuer. A fresh password session is created
// only by the existing sign-in flow, never by the OAuth continuation.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPublicOIDCBrowser(c StoreConfiguration, d ReferenceDependencies, selection OAuthPublicOIDCBrowserConfiguration) (StoreSet, error) {
	ttl := selection.ConsentReuseTTL
	if c.OAuthPublicOIDC == nil || !selection.FreshAuthentication && ttl == 0 ||
		ttl != 0 && !validPublicOIDCConsentReuseTTL(ttl) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_public_oidc_browser"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{
		oidcPublicSilent: ttl, oidcPublicFresh: selection.FreshAuthentication,
	})
}

// ComposeStoresWithOAuthPublicOIDCSilent selects prompt=none for the optional
// managed public openid issuer. Install the selected forward consent-expiry
// history before enabling any accepting writer. Existing approvals without an
// original expiry are not reusable. HTTPS selection remains independent.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPublicOIDCSilent(c StoreConfiguration, d ReferenceDependencies, selection OAuthPublicOIDCSilentConfiguration) (StoreSet, error) {
	ttl := selection.ConsentReuseTTL
	if c.OAuthPublicOIDC == nil || !validPublicOIDCConsentReuseTTL(ttl) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_public_oidc_consent_reuse"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcPublicSilent: ttl})
}

func validPublicOIDCConsentReuseTTL(ttl time.Duration) bool {
	return ttl >= time.Second && ttl <= 24*time.Hour && ttl%time.Microsecond == 0
}

func validReferencePublicOIDCProtocol(p oauth.Config, graphBudget time.Duration, logoutSelected bool, claims confidentialOIDCClaims, updateSelected, registrationSelected, pairwiseSelected bool) bool {
	m := p.ManagedClients
	oidcScopes := []string{"openid"}
	var publicScopes []string
	switch claims {
	case confidentialOIDCSubjectOnly:
	case confidentialOIDCEmail:
		oidcScopes = []string{"email", "openid"}
		publicScopes = oidcScopes
	case confidentialOIDCName:
		oidcScopes = []string{"openid", "profile"}
		publicScopes = oidcScopes
	case confidentialOIDCPhone:
		// Public OIDC clients cannot select phone claims.
		return false
	default:
		return false
	}
	if _, ok := p.Clock.(clock.System); !ok || p.MaximumDuration > graphBudget || m == nil ||
		!m.PublicClients || !m.PublicOIDC || m.ConfidentialOIDC || m.PublicOIDCUpdates != updateSelected ||
		m.PublicPairwiseUpdates != (pairwiseSelected && updateSelected) ||
		pairwiseSelected && (logoutSelected || registrationSelected || claims != confidentialOIDCSubjectOnly) ||
		updateSelected && claims != confidentialOIDCSubjectOnly ||
		!slices.Equal(p.OIDCScopes.Scopes(), oidcScopes) || !slices.Equal(m.PublicOIDCScopes, publicScopes) ||
		(m.DynamicRegistration != nil) != registrationSelected || m.DeviceAuthorization || len(m.Workloads) != 0 ||
		(!logoutSelected && len(m.PostLogoutRedirects) != 0) || pairwiseSelected != (len(m.PublicPairwiseRegistrations) != 0) || len(p.SectorRegistrations) != 0 ||
		p.WorkloadExchange != nil || p.HumanCodeExchange != nil || p.APIKeyExchange != nil || p.OwningClientIntrospection {
		return false
	}
	issuer := p.Issuer.String()
	if !p.Discovery.Enabled || p.Discovery.AuthorizationEndpoint != issuer+"/oauth2/authorize" ||
		p.Discovery.TokenEndpoint != issuer+"/oauth2/token" || p.Discovery.RevocationEndpoint != issuer+"/oauth2/revoke" ||
		p.Discovery.IntrospectionEndpoint != "" {
		return false
	}
	for _, registered := range p.Clients {
		if registered.Public || registered.AuthenticationMethod != "client_secret_basic" ||
			registered.Workload != nil || registered.DeviceAuthorization || registered.SubjectRegistration != nil ||
			slices.Contains(registered.Scopes, "openid") ||
			claims == confidentialOIDCEmail && slices.Contains(registered.Scopes, "email") ||
			claims == confidentialOIDCName && slices.Contains(registered.Scopes, "profile") {
			return false
		}
	}
	return true
}

func (n *oauthConfidentialOIDCState) closeHTTPRates() {
	if n == nil {
		return
	}
	if n.publicRate != nil {
		_ = n.publicRate.Close()
	}
	if n.clientRotation != nil && n.consentRate != nil {
		_ = n.consentRate.Close()
	}
	n.clientMutations.close()
}

// OAuthPublicOIDCAdministration is the selected issuer's in-process
// public-client registration and signing administration handle.
type OAuthPublicOIDCAdministration struct {
	native OAuthConfidentialOIDCAdministration
}

// OAuthPublicOIDCAdministration borrows the explicitly selected native graph.
// No client-management or signing route is mounted.
func (f FeatureSet) OAuthPublicOIDCAdministration() (OAuthPublicOIDCAdministration, error) {
	if f.state == nil || f.state.features == nil || f.state.features.oauthConfidentialOIDC == nil || !f.state.features.oauthConfidentialOIDC.public {
		return OAuthPublicOIDCAdministration{}, identity.UnavailableError{}
	}
	return OAuthPublicOIDCAdministration{native: OAuthConfidentialOIDCAdministration{state: f.state}}, nil
}

// CreateClient requires an explicit secretless public registration and delegates
// the original request and manager authorization to the native issuer.
func (a OAuthPublicOIDCAdministration) CreateClient(ctx context.Context, req oauth.ClientManagementRequest) (oauth.ClientManagementResult, error) {
	if len(req.Scopes) > 2 {
		return oauth.ClientManagementResult{}, identity.InvalidInputError{Field: "reference_oauth_public_oidc.client_class"}
	}
	scopes := slices.Clone(req.Scopes)
	slices.Sort(scopes)
	allowedScopes := slices.Equal(scopes, []string{"openid"}) ||
		a.claimsSelected(confidentialOIDCEmail) && slices.Equal(scopes, []string{"email", "openid"}) ||
		a.claimsSelected(confidentialOIDCName) && slices.Equal(scopes, []string{"openid", "profile"})
	if !req.Public || !allowedScopes || req.DeviceAuthorization ||
		req.SubjectRegistration != nil && !a.pairwiseSelected() || req.Workload != nil || (len(req.PostLogoutRedirects) != 0 && !a.logoutSelected()) {
		return oauth.ClientManagementResult{}, identity.InvalidInputError{Field: "reference_oauth_public_oidc.client_class"}
	}
	return a.native.CreateClient(ctx, req)
}

func (a OAuthPublicOIDCAdministration) claimsSelected(claims confidentialOIDCClaims) bool {
	s := a.native.state
	return s != nil && s.features != nil && s.features.oauthConfidentialOIDC != nil && s.features.oauthConfidentialOIDC.public && s.features.oauthConfidentialOIDC.claims == claims
}

func (a OAuthPublicOIDCAdministration) logoutSelected() bool {
	s := a.native.state
	return s != nil && s.features != nil && s.features.oauthConfidentialOIDC != nil && s.features.oauthConfidentialOIDC.public && s.features.oauthConfidentialOIDC.logout != nil
}

// InstallSigningKey registers a key without publishing or selecting it.
func (a OAuthPublicOIDCAdministration) InstallSigningKey(ctx context.Context, kid string, key *ecdsa.PrivateKey) error {
	return a.native.InstallSigningKey(ctx, kid, key)
}

// PublishSigningKeys durably publishes every installed key.
func (a OAuthPublicOIDCAdministration) PublishSigningKeys(ctx context.Context) ([]oauth.PublicSigningKey, error) {
	return a.native.PublishSigningKeys(ctx)
}

// ActivateSigningKey selects an already published key through native authority.
func (a OAuthPublicOIDCAdministration) ActivateSigningKey(ctx context.Context, kid string) error {
	return a.native.ActivateSigningKey(ctx, kid)
}
