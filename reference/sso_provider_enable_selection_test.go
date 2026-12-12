package reference

import (
	"context"
	"reflect"
	"slices"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type selectionOnlyProviderEnableAuthorization struct{}

func (*selectionOnlyProviderEnableAuthorization) ObserveProviderEnableAuthorization(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderEnableAuthorizationEvidence, error) {
	panic("configuration selection must not evaluate policy")
}

func providerEnableSelectionConfiguration() StoreConfiguration {
	c := StoreConfiguration{
		Session: &SessionConfiguration{}, OTP: &OTPSendConfiguration{}, PasswordSignin: &PasswordSigninConfiguration{}, Organization: &OrganizationConfiguration{},
		SSOProviderEnable: &SSOProviderEnableConfiguration{TenantID: "tenant-a", OrganizationID: "org-a", PolicyID: "provider-enable", KeyReference: "envelope", Authorization: &selectionOnlyProviderEnableAuthorization{}},
	}
	c.PasswordSignin.Native.Transport = password.CookieSignin
	return c
}

func TestSSOProviderEnableProtocolSelection(t *testing.T) {
	t.Run("unselected and native-only remain default off", func(t *testing.T) {
		if err := validateSSOProviderEnableSelection(StoreConfiguration{}); err != nil {
			t.Fatal(err)
		}
		server := Server{state: &storeState{features: &featureState{}}}
		for _, selected := range []*ssoProviderEnableState{nil, {scope: SSOProviderEnableConfiguration{Protocol: "oauth2"}}, {scope: SSOProviderEnableConfiguration{Protocol: "saml"}}} {
			server.state.features.ssoProviderEnable = selected
			features, err := server.appendSSOProviderEnableFeature(nil, identityhttp.NetworkConfig{})
			if err != nil || len(features) != 0 {
				t.Fatal("unselected browser profile exposed provider enablement", err)
			}
		}
	})
	for _, protocol := range []string{"", "oidc", "oauth2", "saml"} {
		t.Run("complete-"+protocol, func(t *testing.T) {
			c := providerEnableSelectionConfiguration()
			c.SSOProviderEnable.Protocol = protocol
			if protocol == "oauth2" || protocol == "saml" {
				c.SSOProviderEnable.DisableAuthorization = &selectionOnlyProviderDisableAuthorization{}
			}
			if protocol == "saml" {
				c.SSOProviderEnable.TrustedOrigin = "https://sp.example"
			}
			if err := validateSSOProviderEnableSelection(c); err != nil {
				t.Fatal("complete independently selected provider-enable profile was rejected", err)
			}
		})
	}
	for _, protocol := range []string{"", "oidc", "oauth2", "saml", "OAuth2"} {
		t.Run("incomplete-"+protocol, func(t *testing.T) {
			c := providerEnableSelectionConfiguration()
			c.SSOProviderEnable.Protocol = protocol
			if protocol == "" || protocol == "oidc" {
				c.SSOProviderEnable.DisableAuthorization = &selectionOnlyProviderDisableAuthorization{}
			}
			if err := validateSSOProviderEnableSelection(c); err == nil {
				t.Fatal("incomplete, mixed or unsupported enable profile was admitted")
			}
		})
	}
	t.Run("typed nil disable owner is not OAuth2 authority", func(t *testing.T) {
		c := providerEnableSelectionConfiguration()
		c.SSOProviderEnable.Protocol = "oauth2"
		var owner *selectionOnlyProviderDisableAuthorization
		c.SSOProviderEnable.DisableAuthorization = owner
		if err := validateSSOProviderEnableSelection(c); err == nil {
			t.Fatal("OAuth2 selection admitted a typed nil disable owner")
		}
	})
	t.Run("SAML requires the fixed SP origin and disable owner", func(t *testing.T) {
		c := providerEnableSelectionConfiguration()
		c.SSOProviderEnable.Protocol = "saml"
		c.SSOProviderEnable.DisableAuthorization = &selectionOnlyProviderDisableAuthorization{}
		for _, origin := range []identityhttp.Origin{"", "http://sp.example", "https://sp.example/callback"} {
			c.SSOProviderEnable.TrustedOrigin = origin
			if err := validateSSOProviderEnableSelection(c); err == nil {
				t.Fatal("SAML accepted an invalid deployment SP origin")
			}
		}
		c.SSOProviderEnable.TrustedOrigin = "https://sp.example"
		c.SSOProviderEnable.DisableAuthorization = nil
		if err := validateSSOProviderEnableSelection(c); err == nil {
			t.Fatal("SAML admitted enablement without the separate disable owner")
		}
	})
}

func TestSSOProviderEnableOAuth2PreservesInstalledMigrationPrefix(t *testing.T) {
	stores := StoreSet{state: &storeState{features: &featureState{ssoProviderEnable: &ssoProviderEnableState{}}}}
	oidc, err := stores.ssoProviderEnableMigrationCatalog(t.Context(), nil)
	if err != nil || len(oidc) != 3 || len(oidc[2].history) != 4 {
		t.Fatal("legacy OIDC selection did not retain only organization authority, domains and static provider prefix", err)
	}
	stores.state.features.ssoProviderEnable.scope.Protocol = "oauth2"
	oauth2, err := stores.ssoProviderEnableMigrationCatalog(t.Context(), nil)
	if err != nil || len(oauth2) != len(oidc)+1 {
		t.Fatal("OAuth2 enable did not append its existing protocol prefix", err)
	}
	for i, original := range oidc {
		if !reflect.DeepEqual(original, oauth2[i]) {
			t.Fatal("OAuth2 enable changed existing OIDC migration identity", original.namespace)
		}
	}
	protocol := oauth2[len(oidc)]
	if protocol.namespace != "identity_enterprise_oauth2" || len(protocol.history) != 2 || protocol.history[0].Version() != 1 || protocol.history[1].Version() != 2 {
		t.Fatal("OAuth2 enable selected browser login or an independently invented protocol history")
	}
	update := StoreSet{state: &storeState{features: &featureState{ssoProviderUpdate: &ssoProviderUpdateState{}}}}
	installed, err := update.ssoProviderUpdateMigrationCatalog(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	selected := slices.IndexFunc(installed, func(h migrationHistory) bool { return h.namespace == protocol.namespace })
	if selected < 0 || !reflect.DeepEqual(installed[selected], protocol) {
		t.Fatal("enablement protocol prefix differs from the already installed update profile")
	}
	combined, err := stores.ssoProviderEnableMigrationCatalog(t.Context(), slices.Clone(installed))
	if err != nil || len(combined) != len(installed)+1 {
		t.Fatal("co-selected enablement duplicated an installed provider/protocol history", err)
	}
	for i, original := range installed {
		if !reflect.DeepEqual(original, combined[i]) {
			t.Fatal("co-selected enablement rewrote an existing migration history", original.namespace)
		}
	}
}

func TestSSOProviderEnableSAMLReusesRegistrationProtocolHistory(t *testing.T) {
	stores := StoreSet{state: &storeState{features: &featureState{
		ssoProviderEnable:       &ssoProviderEnableState{scope: SSOProviderEnableConfiguration{Protocol: "saml"}},
		ssoProviderRegisterSAML: &ssoProviderRegisterSAMLState{},
	}}}
	registered, err := stores.ssoProviderRegisterSAMLMigrationCatalog(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	enabled, err := stores.ssoProviderEnableMigrationCatalog(t.Context(), slices.Clone(registered))
	if err != nil || len(enabled) != len(registered)+1 {
		t.Fatal("enablement added more than the verified-domain prerequisite", err)
	}
	for i, original := range registered {
		if !reflect.DeepEqual(original, enabled[i]) {
			t.Fatal("enablement changed installed registration history", original.namespace)
		}
	}
	last := registered[len(registered)-1]
	if last.namespace != "identity_enterprise_saml" || len(last.history) != 2 {
		t.Fatal("enablement must not select SAML login or replay history")
	}
}
