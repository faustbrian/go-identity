package reference

import (
	"fmt"

	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

// OAuthOIDCClientMutationsConfiguration independently selects managed client
// creation, update and deletion for one Basic or public HTTPS issuer. At least
// one operation must be selected. The embedded configuration selects the same
// shared administrative quota as client creation: supply all its fields only
// when no other administrative feature owns that quota, otherwise leave them
// unset to borrow the existing owner. No operation receives a separate quota.
type OAuthOIDCClientMutationsConfiguration struct {
	OAuthOIDCClientCreateConfiguration
	Create bool
	Update bool
	Delete bool
}

func (OAuthOIDCClientMutationsConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.OAuthOIDCClientMutationsConfiguration(redacted)"))
}

func (OAuthOIDCClientMutationsConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (OAuthOIDCClientMutationsConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ComposeStoresWithOAuthOIDCClientMutations adds only the explicitly selected
// client-management operations to one default-subject managed Basic or public
// HTTPS issuer. Operations use the original primary password session and stored
// synchronizer, the selected issuer's native management authority and one shared
// atomic administrative quota. Update requires the matching native managed OIDC
// update profile; creation and deletion do not enable that profile. Apply the
// issuer and shared atomic rate histories before accepting traffic. Default
// compositions and ComposeStoresWithOAuthOIDCClientCreate remain unchanged.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthOIDCClientMutations(c StoreConfiguration, d ReferenceDependencies, selection OAuthOIDCClientMutationsConfiguration) (StoreSet, error) {
	confidential := c.OAuthConfidentialOIDC != nil && c.HTTPOAuthConfidentialOIDC != nil &&
		c.OAuthPublicOIDC == nil && c.HTTPOAuthPublicOIDC == nil
	public := c.OAuthPublicOIDC != nil && c.HTTPOAuthPublicOIDC != nil &&
		c.OAuthConfidentialOIDC == nil && c.HTTPOAuthConfidentialOIDC == nil
	if !selection.Create && !selection.Update && !selection.Delete ||
		!confidential && !public || c.HTTPRate == nil || c.HTTPPasswordSignin == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_oidc_client_mutations"}
	}

	rate := *c.HTTPRate
	rate.AtomicAdmission = true
	c.HTTPRate = &rate
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcClientMutations: &selection})
}

type oauthOIDCClientMutationsState struct {
	create    bool
	update    bool
	delete    bool
	owner     oauth.Owner
	sessions  *session.SessionService
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (n *oauthOIDCClientMutationsState) close() {
	if n != nil && n.ownsAdmin {
		_ = n.admin.Close()
	}
}
