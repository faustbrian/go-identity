//go:build integration

package reference_test

import (
	"testing"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/reference"
)

// The existing real PostgreSQL/HTTPS journey registers and enables the exact
// provider, signs in its linked member, reads/logs out the session, then proves
// issuer and unlinked-subject denials with terminal replay protection.
func TestReferencePostgresEnterpriseOAuth2BasicJourney(t *testing.T) {
	proof := &referenceEnterpriseOAuth2BasicProof{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOAuth2: true, enterpriseOAuth2Basic: proof,
	})
	if proof.provider == nil || proof.provider.basicPosts.Load() != proof.provider.posts.Load() || proof.provider.basicPosts.Load() != 2 {
		t.Fatal("enterprise OAuth2 did not use only Basic for happy and unlinked-subject denial exchanges")
	}
}

type referenceEnterpriseOAuth2BasicProof struct{ provider *referenceEnterpriseIssuer }

func (p *referenceEnterpriseOAuth2BasicProof) configure(c *reference.StoreConfiguration, provider *referenceEnterpriseIssuer) {
	c.EnterpriseOAuth2.Exchange.Profile.ClientAuthentication = oauth.ClientSecretBasic
	provider.oauth2Basic = true
	p.provider = provider
}
