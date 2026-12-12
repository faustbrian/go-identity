package reference

import (
	"context"
	"slices"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type selectionOnlyProviderUpdateAuthorization struct{}

func (selectionOnlyProviderUpdateAuthorization) ObserveProviderUpdateAuthorization(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	panic("configuration selection must not evaluate policy")
}

func TestSSOProviderUpdateSelection(t *testing.T) {
	configuration := func() StoreConfiguration {
		c := StoreConfiguration{
			Session: &SessionConfiguration{}, OTP: &OTPSendConfiguration{}, PasswordSignin: &PasswordSigninConfiguration{}, Organization: &OrganizationConfiguration{},
			SSOProviderUpdate: &SSOProviderUpdateConfiguration{TenantID: "tenant-a", OrganizationID: "org-a", PolicyID: "provider-update", KeyReference: "envelope", Authorization: selectionOnlyProviderUpdateAuthorization{}},
		}
		c.PasswordSignin.Native.Transport = password.CookieSignin
		return c
	}
	t.Run("native selection does not require directory or organization HTTP", func(t *testing.T) {
		if err := validateSSOProviderUpdateSelection(configuration()); err != nil {
			t.Fatal("finite update selection required an unrelated feature", err)
		}
	})
	t.Run("unselected graph exposes no update feature", func(t *testing.T) {
		if err := validateSSOProviderUpdateSelection(StoreConfiguration{}); err != nil {
			t.Fatal(err)
		}
		s := Server{state: &storeState{features: &featureState{}}}
		features, err := s.appendSSOProviderUpdateFeature(nil, identityhttp.NetworkConfig{})
		if err != nil || len(features) != 0 {
			t.Fatal("unselected graph exposed a provider operation", err)
		}
		s.state.features.ssoProviderUpdate = &ssoProviderUpdateState{}
		features, err = s.appendSSOProviderUpdateFeature(nil, identityhttp.NetworkConfig{})
		if err != nil || len(features) != 0 {
			t.Fatal("native-only selection exposed a provider operation", err)
		}
	})
	t.Run("native histories preserve the shared provider and protocol prefixes", func(t *testing.T) {
		stores := StoreSet{state: &storeState{features: &featureState{ssoProviderUpdate: &ssoProviderUpdateState{}}}}
		selected, err := stores.ssoProviderUpdateMigrationCatalog(t.Context(), nil)
		if err != nil || len(selected) != 3 {
			t.Fatal("update did not select only native organization authority, provider and protocol custody", err)
		}
		providers, err := enterpriseProviderMigrationHistory(t.Context(), true, false)
		if err != nil {
			t.Fatal(err)
		}
		providerIndex := slices.IndexFunc(selected, func(h migrationHistory) bool { return h.namespace == providers.namespace })
		if providerIndex < 0 || len(selected[providerIndex].history) != 4 {
			t.Fatal("update selected another registry or login-only histories")
		}
		for i, migration := range selected[providerIndex].history {
			if migration.Version() != providers.history[i].Version() || migration.Checksum() != providers.history[i].Checksum() {
				t.Fatal("update changed the existing provider prefix")
			}
		}
		stores.state.features.enterpriseOAuth2 = &enterpriseOAuth2State{sessionSchema: "sessions"}
		full, err := stores.enterpriseOAuth2MigrationCatalog(t.Context(), nil)
		if err != nil || len(full) != 2 || len(selected[2].history) != 2 || selected[2].namespace != full[0].namespace {
			t.Fatal("update selected another protocol history or OAuth2 sign-in suffix", err)
		}
		for i, migration := range selected[2].history {
			if migration.Version() != full[0].history[i].Version() || migration.Checksum() != full[0].history[i].Checksum() {
				t.Fatal("update changed the existing OAuth2 protocol prefix")
			}
		}
		combined, err := stores.ssoProviderUpdateMigrationCatalog(t.Context(), selected)
		if err != nil || len(combined) != len(selected) {
			t.Fatal("update duplicated an installed native history", err)
		}
	})
	for _, missing := range []string{"native", "session", "request-custody", "password-profile", "organization", "authority", "tenant", "organization-id", "policy-id", "envelope-key", "rate", "origins", "cookie-transport", "discovery-profile"} {
		t.Run(missing, func(t *testing.T) {
			c := configuration()
			c.HTTPRate = &HTTPRateConfiguration{}
			c.HTTPSSOProviderUpdate = &HTTPSSOProviderUpdateConfiguration{Origins: []identityhttp.Origin{"https://identity.example.test"}}
			switch missing {
			case "native":
				c.SSOProviderUpdate = nil
			case "session":
				c.Session = nil
			case "request-custody":
				c.OTP = nil
			case "password-profile":
				c.PasswordSignin = nil
			case "organization":
				c.Organization = nil
			case "authority":
				c.SSOProviderUpdate.Authorization = nil
			case "tenant":
				c.SSOProviderUpdate.TenantID = ""
			case "organization-id":
				c.SSOProviderUpdate.OrganizationID = ""
			case "policy-id":
				c.SSOProviderUpdate.PolicyID = ""
			case "envelope-key":
				c.SSOProviderUpdate.KeyReference = ""
			case "rate":
				c.HTTPRate = nil
			case "origins":
				c.HTTPSSOProviderUpdate.Origins = nil
			case "cookie-transport":
				c.PasswordSignin.Native.Transport = password.BearerSignin
			case "discovery-profile":
				c.ProviderDiscovery = &ProviderDiscoveryConfiguration{}
			}
			if err := validateSSOProviderUpdateSelection(c); err == nil {
				t.Fatal("incomplete or incompatible update selection was accepted")
			}
		})
	}
}
