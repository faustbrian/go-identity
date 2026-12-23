package reference

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestOAuthServerConfidentialClaimsUpdateSelection(t *testing.T) {
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	scopes, _ := oauth.NewOIDCScopeCatalog([]string{"openid", "email"})
	p := oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Clock: clock.System{}, Issuer: issuer, MaximumDuration: time.Second, OIDCScopes: scopes,
		ManagedClients: &oauth.ManagedClientPolicy{ConfidentialOIDC: true, ConfidentialOIDCUpdates: true, ConfidentialOIDCClaimsUpdates: true, ConfidentialOIDCScopes: []string{"email", "openid"}},
		Discovery:      oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer.String() + "/oauth2/authorize", TokenEndpoint: issuer.String() + "/oauth2/token", RevocationEndpoint: issuer.String() + "/oauth2/revoke"}}
	if !validReferenceConfidentialOIDCProtocol(p, 2*time.Second, false, confidentialOIDCEmail, false, true) {
		t.Fatal("explicit confidential email update profile rejected")
	}
	if validReferenceConfidentialOIDCProtocol(p, 2*time.Second, false, confidentialOIDCEmail, false, false) {
		t.Fatal("ordinary email composition enabled mutation profile")
	}
	p.ManagedClients.ConfidentialOIDCClaimsUpdates = false
	if validReferenceConfidentialOIDCProtocol(p, 2*time.Second, false, confidentialOIDCEmail, false, true) {
		t.Fatal("email mutation without separate claims selection")
	}
	p.ManagedClients.ConfidentialOIDCUpdates = false
	if !validReferenceConfidentialOIDCProtocol(p, 2*time.Second, false, confidentialOIDCEmail, false, false) {
		t.Fatal("ordinary email profile changed")
	}
}

func TestOAuthServerConfidentialClaimsUpdateRejectsMissingGraphBeforeIO(t *testing.T) {
	_, err := ComposeStoresWithOAuthServerConfidentialEmailClientUpdates(StoreConfiguration{}, ReferenceDependencies{}, OAuthOIDCClientCreateConfiguration{})
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "reference_oauth_server_confidential_claims_update" {
		t.Fatal("missing selected graph was not rejected before dependencies", err)
	}
}
