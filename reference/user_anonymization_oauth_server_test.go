package reference

import (
	"errors"
	"slices"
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

// The native histories cover exactly the installed storage: the checkpoint in
// the home schema, device indexes in the device schema, and pairwise and hint
// indexes in the OIDC schema when those suffixes are selected.
func TestUserAnonymizationOAuthServerMigrations(t *testing.T) {
	type want struct {
		namespace, schema string
		tables            []string
	}
	check := func(name string, got []UserAnonymizationOAuthServerMigration, expected []want) {
		t.Helper()
		if len(got) != len(expected) {
			t.Fatal(name, "histories", len(got))
		}
		for i, w := range expected {
			if got[i].Namespace != w.namespace || got[i].schema != w.schema || !slices.Equal(got[i].tables, w.tables) {
				t.Fatal(name, "history", i, got[i].Namespace, got[i].schema, got[i].tables)
			}
			steps, err := got[i].Source.Load(t.Context())
			if err != nil || len(steps) != len(w.tables) || len(got[i].Namespace) > userAnonymizationOAuthServerNamespaceLimit {
				t.Fatal(name, "history source", i, len(steps), err)
			}
		}
	}
	device := &userAnonymizationOAuthServerState{sweep: []string{"oauth_device"}, deviceSchema: "oauth_device"}
	check("device", device.migrations(nil), []want{
		{"oauth_anon_ckpt_oauth_device", "oauth_device", []string{"user_anonymizations"}},
		{"oauth_anon_dev_oauth_device", "oauth_device", []string{"devices_issuance_user", "devices_grant_user"}},
	})
	oidcState := &oauthConfidentialOIDCState{schema: "oauth_oidc", pairwise: &oauthConfidentialOIDCPairwiseState{}, logout: &oauthConfidentialOIDCLogoutState{}}
	oidc := &userAnonymizationOAuthServerState{sweep: []string{"oauth_oidc", "oauth_user_key_history"}}
	check("oidc", oidc.migrations(oidcState), []want{
		{"oauth_anon_ckpt_oauth_oidc", "oauth_oidc", []string{"user_anonymizations"}},
		{"oauth_anon_pw_oauth_oidc", "oauth_oidc", []string{"subject_bindings_user", "grant_subject_bindings_user"}},
		{"oauth_anon_hint_oauth_oidc", "oauth_oidc", []string{"issued_id_token_hints_grant"}},
	})
	plain := &oauthConfidentialOIDCState{schema: "oauth_oidc"}
	check("oidc without suffixes", oidc.migrations(plain), []want{{"oauth_anon_ckpt_oauth_oidc", "oauth_oidc", []string{"user_anonymizations"}}})
}
