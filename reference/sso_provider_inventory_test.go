package reference

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-sso"
)

func TestSSOProviderInventorySelection(t *testing.T) {
	configuration := func() StoreConfiguration {
		c := StoreConfiguration{
			Session: &SessionConfiguration{}, OTP: &OTPSendConfiguration{}, PasswordSignin: &PasswordSigninConfiguration{}, Organization: &OrganizationConfiguration{},
			SSOProviderInventory: &SSOProviderInventoryConfiguration{TenantID: "tenant-a", OrganizationID: "org-a", PolicyID: "provider-read", KeyReference: "envelope"},
		}
		c.PasswordSignin.Native.Transport = password.CookieSignin
		return c
	}
	t.Run("unselected graph remains valid", func(t *testing.T) {
		if err := validateSSOProviderInventorySelection(StoreConfiguration{}); err != nil {
			t.Fatal(err)
		}
		s := Server{state: &storeState{features: &featureState{}}}
		features, err := s.appendSSOProviderInventoryFeature(nil, identityhttp.NetworkConfig{})
		if err != nil || len(features) != 0 {
			t.Fatal("unselected graph exposed provider reads", err)
		}
		s.state.features.ssoProviderInventory = &ssoProviderInventoryState{}
		features, err = s.appendSSOProviderInventoryFeature(nil, identityhttp.NetworkConfig{})
		if err != nil || len(features) != 0 {
			t.Fatal("native-only selection exposed provider reads", err)
		}
	})
	t.Run("request cannot replace trusted tenant or organization", func(t *testing.T) {
		s := &ssoProviderInventoryState{scope: *configuration().SSOProviderInventory}
		browser := ssohttp.ProviderInventoryBrowser{TenantID: "tenant-a", Network: netip.MustParseAddr("127.0.0.1")}
		if _, err := s.ListProviders(t.Context(), browser, ssohttp.ProviderInventoryListRequest{OrganizationID: "foreign", Limit: 1}); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("foreign organization reached native provider access", err)
		}
		browser.TenantID = "foreign"
		if _, err := s.GetProvider(t.Context(), browser, "provider-a"); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("foreign tenant reached native provider access", err)
		}
	})
	t.Run("native histories preserve installed provider protocol and governance identities", func(t *testing.T) {
		stores := StoreSet{state: &storeState{features: &featureState{ssoProviderInventory: &ssoProviderInventoryState{}}}}
		selected, err := stores.ssoProviderInventoryMigrationCatalog(t.Context(), nil)
		if err != nil || len(selected) != 4 {
			t.Fatal("inventory did not select only native organization authority, provider, protocol and governance custody", err)
		}
		wantNamespaces := []string{"identity_organization_credential_authority", "identity_enterprise_oidc", "identity_enterprise_oauth2", "identity_sso_enforcement"}
		for i, history := range selected {
			if history.namespace != wantNamespaces[i] {
				t.Fatal("inventory selected an unrelated native history", history.namespace)
			}
		}
		providers, err := enterpriseProviderMigrationHistory(t.Context(), true, false)
		if err != nil || len(selected[1].history) != 4 || len(selected[2].history) != 2 || len(selected[3].history) != 1 {
			t.Fatal("inventory selected login or required-enforcement recovery suffixes", err)
		}
		for i, migration := range selected[1].history {
			if migration.Version() != providers.history[i].Version() || migration.Checksum() != providers.history[i].Checksum() {
				t.Fatal("inventory rewrote installed provider history")
			}
		}
		full, err := requiredSSOMigrationCatalog(t.Context(), nil, "sessions")
		if err != nil {
			t.Fatal(err)
		}
		combined, err := stores.ssoProviderInventoryMigrationCatalog(t.Context(), slices.Clone(full))
		if err != nil || len(combined) != len(full)+1 {
			t.Fatal("inventory duplicated required governance or added another registry", err)
		}
		for i, history := range full {
			if !reflect.DeepEqual(history, combined[i]) {
				t.Fatal("inventory changed an existing native history", history.namespace)
			}
		}
		fullEnforcement := slices.IndexFunc(full, func(h migrationHistory) bool { return h.namespace == "identity_sso_enforcement" })
		if selected[3].history[0].Checksum() != full[fullEnforcement].history[0].Checksum() {
			t.Fatal("inventory governance prefix differs from native required enforcement")
		}
	})
	t.Run("native selection requires no other provider feature", func(t *testing.T) {
		if err := validateSSOProviderInventorySelection(configuration()); err != nil {
			t.Fatal("inventory required update, directory, login or organization HTTP", err)
		}
	})
	for _, missing := range []string{"native", "session", "request-custody", "password-profile", "organization", "tenant", "organization-id", "policy-id", "envelope-key", "rate", "cookie-transport", "discovery-profile", "workload-profile"} {
		t.Run(missing, func(t *testing.T) {
			c := configuration()
			c.HTTPRate = &HTTPRateConfiguration{}
			c.HTTPSSOProviderInventory = &HTTPSSOProviderInventoryConfiguration{}
			switch missing {
			case "native":
				c.SSOProviderInventory = nil
			case "session":
				c.Session = nil
			case "request-custody":
				c.OTP = nil
			case "password-profile":
				c.PasswordSignin = nil
			case "organization":
				c.Organization = nil
			case "tenant":
				c.SSOProviderInventory.TenantID = ""
			case "organization-id":
				c.SSOProviderInventory.OrganizationID = ""
			case "policy-id":
				c.SSOProviderInventory.PolicyID = ""
			case "envelope-key":
				c.SSOProviderInventory.KeyReference = ""
			case "rate":
				c.HTTPRate = nil
			case "cookie-transport":
				c.PasswordSignin.Native.Transport = password.BearerSignin
			case "discovery-profile":
				c.ProviderDiscovery = &ProviderDiscoveryConfiguration{}
			case "workload-profile":
				c.OAuthWorkload = &OAuthWorkloadConfiguration{}
			}
			if err := validateSSOProviderInventorySelection(c); err == nil {
				t.Fatal("incomplete or incompatible inventory selection was accepted")
			}
		})
	}
}
