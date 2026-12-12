package reference

import (
	"slices"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSSOProviderRegisterOAuthSelection(t *testing.T) {
	c := staticOIDCRegistrationSelection()
	base := c.SSOProviderRegisterOIDC
	c.SSOProviderRegisterOIDC = nil
	c.SSOProviderRegisterOAuth = &SSOProviderRegisterOAuthConfiguration{
		TenantID: base.TenantID, OrganizationID: base.OrganizationID,
		PolicyID: base.PolicyID, KeyReference: base.KeyReference, Authorization: base.Authorization,
	}
	if err := validateSSOProviderRegisterOAuthSelection(c); err != nil {
		t.Fatal("OAuth2 registration needs no OIDC selection", err)
	}
	server := Server{state: &storeState{features: &featureState{}}}
	for _, owner := range []*ssoProviderRegisterOIDCState{nil, {}} {
		server.state.features.ssoProviderRegisterOAuth = owner
		features, err := server.appendSSOProviderRegisterOAuthFeature(nil, identityhttp.NetworkConfig{})
		if err != nil || len(features) != 0 {
			t.Fatal("unselected OAuth2 transport exposed a route", err)
		}
	}
	c.HTTPSSOProviderRegisterOAuth = &HTTPSSOProviderRegisterOAuthConfiguration{
		Origins: []identityhttp.Origin{"https://identity.example.test"},
	}
	if err := validateSSOProviderRegisterOAuthSelection(c); err == nil {
		t.Fatal("browser registration accepted a missing shared administrative budget")
	}
	c.SSOProviderRegisterOAuth = nil
	if err := validateSSOProviderRegisterOAuthSelection(c); err == nil {
		t.Fatal("browser registration accepted a missing native authority")
	}
}

func TestSSOProviderRegisterOAuthRetainsStaticProviderProtocolHistory(t *testing.T) {
	s := StoreSet{state: &storeState{features: &featureState{ssoProviderRegisterOAuth: &ssoProviderRegisterOIDCState{}}}}
	catalog, err := s.ssoProviderRegisterOAuthMigrationCatalog(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	protocol := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oauth2" })
	provider := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oidc" })
	if protocol < 0 || provider < 0 || provider >= protocol || len(catalog[provider].history) != 4 || len(catalog[protocol].history) != 2 {
		t.Fatal("OAuth2 registration failed to retain the static provider prefix, or selected login migrations")
	}
	repeated, err := s.ssoProviderRegisterOAuthMigrationCatalog(t.Context(), slices.Clone(catalog))
	if err != nil || len(repeated) != len(catalog) {
		t.Fatal("OAuth2 registration replaced or duplicated an existing native migration owner", err)
	}
}
