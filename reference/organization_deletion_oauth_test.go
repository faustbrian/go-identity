package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

// The oauth-server consumer sweeps every schema that can hold an organization
// grant, with the API-key and membership storage each selected where its
// feature is; oauth-server/oidc holds none. Their read indexes go where that
// storage is installed, and each composed consumer needs its evidence key.
func TestOrganizationDeletionOAuthSelection(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	closure := OrganizationDeletionClosureConfiguration{OAuthServerEvidenceKey: key, OIDCEvidenceKey: key, OAuthBatchLimit: 10}
	both := []string{"oauth-server", "oauth-server/oidc"}
	c := StoreConfiguration{OAuthPublicOIDC: &OAuthPublicOIDCConfiguration{Schema: "oidc_oauth"}, OAuthOrganizationAPIKeyExchange: &OAuthOrganizationAPIKeyExchangeConfiguration{Schema: "org_oauth"},
		RetainOAuthOrganizationAPIKeyExchangeHistorySchema: "retained_oauth"}
	profiles := referenceWorkflowProfiles{oauthSessionAccess: &OAuthSessionAccessConfiguration{Schema: "access_oauth"}, oauthSessionAccessMembership: &OAuthMembershipSessionAccessConfiguration{}}
	c.OAuthUserAPIKeyExchange = &OAuthUserAPIKeyExchangeConfiguration{Schema: "user_oauth"}
	got, err := composeOrganizationDeletionOAuth(c, profiles, both, closure)
	if err != nil || len(got.server) != 5 || got.oidc == nil || got.oidc.Schema != "oidc_oauth" || got.oidc.Consumer != oauthpg.OrganizationDeletionOIDCConsumerID {
		t.Fatal("unexpected OAuth deletion selection", got, err)
	}
	// Every composed OAuth schema is swept; only the selected features'
	// storage is required.
	want := []oauthpg.OrganizationDeletionConfig{
		{Schema: "oidc_oauth"}, {Schema: "org_oauth", APIKeyExchange: true}, {Schema: "retained_oauth", APIKeyExchange: true}, {Schema: "access_oauth", Membership: true}, {Schema: "user_oauth"},
	}
	for i, w := range want {
		s := got.server[i]
		if s.Schema != w.Schema || s.APIKeyExchange != w.APIKeyExchange || s.Membership != w.Membership || s.Consumer != oauthpg.OrganizationDeletionOAuthServerConsumerID || s.Limit != 10 {
			t.Fatal("unexpected oauth-server sweep", i, s.Schema, s.APIKeyExchange, s.Membership)
		}
	}
	if len(got.apiKeyIndexes) != 2 || got.apiKeyIndexes[0] != "org_oauth" || got.apiKeyIndexes[1] != "retained_oauth" || len(got.membershipIndexes) != 1 || got.membershipIndexes[0] != "access_oauth" || len(got.migrations()) != 3 {
		t.Fatal("index histories do not follow the organization grant storage", got.apiKeyIndexes, got.membershipIndexes)
	}
	// Without organization grant storage the consumer still sweeps a composed
	// OAuth schema, whose installed storage it inspects.
	plain, err := composeOrganizationDeletionOAuth(StoreConfiguration{OAuthPublicOIDC: &OAuthPublicOIDCConfiguration{Schema: "oidc_oauth"}}, referenceWorkflowProfiles{}, both, closure)
	if err != nil || len(plain.server) != 1 || plain.server[0].Schema != "oidc_oauth" || plain.server[0].APIKeyExchange || plain.server[0].Membership || len(plain.migrations()) != 0 {
		t.Fatal("an OIDC-only graph did not sweep its OAuth schema", plain, err)
	}
	if none, err := composeOrganizationDeletionOAuth(StoreConfiguration{}, referenceWorkflowProfiles{}, []string{"organization"}, OrganizationDeletionClosureConfiguration{}); err != nil || none.server != nil || none.oidc != nil {
		t.Fatal("an uncomposed OAuth server selected consumers", err)
	}
	for name, broken := range map[string]OrganizationDeletionClosureConfiguration{
		"server key": {OIDCEvidenceKey: key, OAuthBatchLimit: 10}, "oidc key": {OAuthServerEvidenceKey: key, OAuthBatchLimit: 10}, "limit": {OAuthServerEvidenceKey: key, OIDCEvidenceKey: key},
	} {
		if _, err := composeOrganizationDeletionOAuth(c, profiles, both, broken); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal(name, "accepted", err)
		}
	}
}
