package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

// OAuthOIDCClientCreateConfiguration selects the canonical shared admin
// quota for managed OAuth client creation. Supply all three fields if this
// is the only selected administrative HTTP feature, or leave them unset to
// borrow the graph's existing admin quota. Denied must durably record rejected
// admission within its supplied context.
type OAuthOIDCClientCreateConfiguration struct {
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (OAuthOIDCClientCreateConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.OAuthOIDCClientCreateConfiguration(redacted)"))
}

func (OAuthOIDCClientCreateConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (OAuthOIDCClientCreateConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ComposeStoresWithOAuthOIDCClientCreate selects keyed client creation for
// one managed default-subject Basic or public HTTPS issuer. It uses the
// original current primary password session and stored synchronizer, the
// issuer's native management authority, and the shared admin quota. Apply
// the issuer and shared atomic rate histories before accepting traffic.
// Default compositions and other management operations remain unchanged.
func ComposeStoresWithOAuthOIDCClientCreate(c StoreConfiguration, d ReferenceDependencies, selection OAuthOIDCClientCreateConfiguration) (StoreSet, error) {
	confidential := c.OAuthConfidentialOIDC != nil && c.HTTPOAuthConfidentialOIDC != nil && c.OAuthPublicOIDC == nil
	public := c.OAuthPublicOIDC != nil && c.HTTPOAuthPublicOIDC != nil && c.OAuthConfidentialOIDC == nil
	if (!confidential && !public) || c.HTTPRate == nil || c.HTTPPasswordSignin == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_oidc_client_create"}
	}
	rate := *c.HTTPRate
	rate.AtomicAdmission = true
	c.HTTPRate = &rate
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcClientCreate: &selection})
}

type oauthOIDCClientCreateState struct {
	owner     oauth.Owner
	sessions  *session.SessionService
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (n *oauthOIDCClientCreateState) close() {
	if n != nil && n.ownsAdmin {
		_ = n.admin.Close()
	}
}
