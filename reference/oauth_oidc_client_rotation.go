package reference

import (
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

// OAuthOIDCClientRotationConfiguration explicitly enables managed confidential
// client secret rotation. It supplies no policy, credential or independent rate
// budget; the configured issuer and shared HTTPRate retain those responsibilities.
type OAuthOIDCClientRotationConfiguration struct {
	Enable bool
}

// ComposeStoresWithOAuthOIDCClientRotation selects only secret rotation for the
// managed default-subject Basic HTTPS issuer. Each delivery uses its original
// ordinary password session and stored synchronizer, current native management
// authority and the canonical shared KeyedSecret limiter with atomic admission.
// Apply the existing issuer and shared atomic rate histories before accepting
// traffic. This adds no schema, public-client profile or other management route.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthOIDCClientRotation(c StoreConfiguration, d ReferenceDependencies, selection OAuthOIDCClientRotationConfiguration) (StoreSet, error) {
	if !selection.Enable || c.OAuthConfidentialOIDC == nil || c.HTTPOAuthConfidentialOIDC == nil ||
		c.OAuthPublicOIDC != nil || c.HTTPOAuthPublicOIDC != nil || c.HTTPRate == nil || c.HTTPPasswordSignin == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_oidc_client_rotation"}
	}
	rate := *c.HTTPRate
	rate.AtomicAdmission = true
	c.HTTPRate = &rate
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcClientRotation: true})
}

type oauthOIDCClientRotationState struct {
	owner    oauth.Owner
	sessions *session.SessionService
}
