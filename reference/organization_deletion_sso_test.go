package reference

import (
	"testing"

	ssopg "github.com/faustbrian/go-sso/postgres"
)

// The sso custody declaration follows the feature predicates that install
// each table, so it matches what the graph migrated.
func TestSSOOrganizationDeletionCustodyFollowsComposition(t *testing.T) {
	for name, tc := range map[string]struct {
		features featureState
		want     ssopg.ProviderDeletionSSOCustody
	}{
		"nothing composed": {},
		"oidc sign-in":     {featureState{enterpriseOIDC: &enterpriseOIDCState{sessionSchema: "sessions"}}, ssopg.ProviderDeletionSSOCustody{LoginTransactions: true, TokenVault: true}},
		"oauth2 grant lifecycle": {featureState{enterpriseOAuth2: &enterpriseOAuth2State{sessionSchema: "sessions", grantRevocationHistory: true}},
			ssopg.ProviderDeletionSSOCustody{LoginTransactions: true, TokenVault: true, GrantFences: true, GrantRevocationReceipts: true}},
		"saml idp and logout": {featureState{enterpriseSAML: &enterpriseSAMLState{sessionSchema: "sessions", idpStorage: true, logout: &enterpriseSAMLLogoutState{}}},
			ssopg.ProviderDeletionSSOCustody{LoginTransactions: true, TokenVault: true, SAMLIDPConfirmations: true, SAMLLogoutSubjects: true}},
	} {
		if got := ssoOrganizationDeletionCustody(&tc.features); got != tc.want {
			t.Fatal(name, got, tc.want)
		}
	}
}
