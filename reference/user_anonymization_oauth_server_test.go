package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// The OAuth server consumers are required exactly when an OAuth server schema
// is composed, and sweep every composed schema, a retained user API-key
// exchange history included, in a fixed order with one checkpoint home.
func TestUserAnonymizationOAuthServerSelection(t *testing.T) {
	retained := StoreConfiguration{RetainOAuthUserAPIKeyExchangeHistorySchema: "oauth_user_key_history"}
	if got := userAnonymizationOAuthServerSchemas(retained, referenceWorkflowProfiles{}); len(got) != 1 || got[0] != "oauth_user_key_history" {
		t.Fatal("retained history schema not swept", got)
	}
	both := StoreConfiguration{OAuthPublicOIDC: &OAuthPublicOIDCConfiguration{Schema: "oauth_oidc"}, RetainOAuthUserAPIKeyExchangeHistorySchema: "oauth_user_key_history"}
	if got := userAnonymizationOAuthServerSchemas(both, referenceWorkflowProfiles{}); len(got) != 2 || got[0] != "oauth_oidc" || got[1] != "oauth_user_key_history" {
		t.Fatal("co-selected schemas not swept in fixed order with the issuer as home", got)
	}
	n := &userAnonymizationState{}
	var invalid identity.InvalidInputError
	missing := retained
	missing.UserAnonymization = &UserAnonymizationConfiguration{}
	if err := attachUserAnonymizationOAuthServer(missing, ReferenceDependencies{}, referenceWorkflowProfiles{}, n); !errors.As(err, &invalid) || n.oauthServer != nil {
		t.Fatal("a composed OAuth server schema without its consumers was accepted", err)
	}
	orphan := StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{OAuthServer: &UserAnonymizationOAuthServerConfig{BatchSize: 1}}}
	if err := attachUserAnonymizationOAuthServer(orphan, ReferenceDependencies{}, referenceWorkflowProfiles{}, n); !errors.As(err, &invalid) || n.oauthServer != nil {
		t.Fatal("OAuth server consumers without a schema were accepted", err)
	}
	if err := attachUserAnonymizationOAuthServer(StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{}}, ReferenceDependencies{}, referenceWorkflowProfiles{}, n); err != nil || n.oauthServer != nil {
		t.Fatal("a graph without OAuth server storage composed the consumers", err)
	}
	unbounded := retained
	unbounded.UserAnonymization = &UserAnonymizationConfiguration{OAuthServer: &UserAnonymizationOAuthServerConfig{BatchSize: 0}}
	if err := attachUserAnonymizationOAuthServer(unbounded, ReferenceDependencies{}, referenceWorkflowProfiles{}, n); !errors.As(err, &invalid) {
		t.Fatal("a zero batch size was accepted", err)
	}
}
