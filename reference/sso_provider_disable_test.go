package reference

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identityhttp "github.com/faustbrian/go-identity/http"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type selectionOnlyProviderDisableAuthorization struct{}

func (*selectionOnlyProviderDisableAuthorization) ObserveProviderDisableAuthorization(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderDisableAuthorizationEvidence, error) {
	panic("configuration selection must not evaluate policy")
}

func providerDisableSelectionConfiguration() StoreConfiguration {
	c := StoreConfiguration{
		Session: &SessionConfiguration{}, OTP: &OTPSendConfiguration{}, PasswordSignin: &PasswordSigninConfiguration{}, Organization: &OrganizationConfiguration{},
		SSOProviderDisable: &SSOProviderDisableConfiguration{TenantID: "tenant-a", OrganizationID: "org-a", Protocol: "oidc", PolicyID: "provider-disable", KeyReference: "envelope", Authorization: &selectionOnlyProviderDisableAuthorization{}},
	}
	c.PasswordSignin.Native.Transport = password.CookieSignin
	return c
}

func TestSSOProviderDisableSelection(t *testing.T) {
	for _, protocol := range []string{"oidc", "oauth2"} {
		t.Run(protocol+" is independently selectable", func(t *testing.T) {
			c := providerDisableSelectionConfiguration()
			c.SSOProviderDisable.Protocol = protocol
			if err := validateSSOProviderDisableSelection(c); err != nil {
				t.Fatal("finite disable selection required an unrelated feature", err)
			}
		})
	}
	t.Run("unselected and native-only graphs expose no disable route", func(t *testing.T) {
		if err := validateSSOProviderDisableSelection(StoreConfiguration{}); err != nil {
			t.Fatal(err)
		}
		s := Server{state: &storeState{features: &featureState{}}}
		features, err := s.appendSSOProviderDisableFeature(nil, identityhttp.NetworkConfig{})
		if err != nil || len(features) != 0 {
			t.Fatal("unselected graph exposed a provider operation", err)
		}
		s.state.features.ssoProviderDisable = &ssoProviderDisableState{}
		features, err = s.appendSSOProviderDisableFeature(nil, identityhttp.NetworkConfig{})
		if err != nil || len(features) != 0 {
			t.Fatal("native-only selection exposed a provider operation", err)
		}
	})
	for _, missing := range []string{"native", "session", "request-custody", "password-profile", "organization", "authority", "typed-nil-authority", "tenant", "organization-id", "policy-id", "envelope-key", "rate", "origins", "cookie-transport", "discovery-profile", "workload-profile", "standalone-passkey", "empty-protocol", "saml-protocol", "protocol-alias"} {
		t.Run(missing, func(t *testing.T) {
			c := providerDisableSelectionConfiguration()
			c.HTTPRate = &HTTPRateConfiguration{}
			c.HTTPSSOProviderDisable = &HTTPSSOProviderDisableConfiguration{Origins: []identityhttp.Origin{"https://identity.example.test"}}
			switch missing {
			case "native":
				c.SSOProviderDisable = nil
			case "session":
				c.Session = nil
			case "request-custody":
				c.OTP = nil
			case "password-profile":
				c.PasswordSignin = nil
			case "organization":
				c.Organization = nil
			case "authority":
				c.SSOProviderDisable.Authorization = nil
			case "typed-nil-authority":
				var owner *selectionOnlyProviderDisableAuthorization
				c.SSOProviderDisable.Authorization = owner
			case "tenant":
				c.SSOProviderDisable.TenantID = ""
			case "organization-id":
				c.SSOProviderDisable.OrganizationID = ""
			case "policy-id":
				c.SSOProviderDisable.PolicyID = ""
			case "envelope-key":
				c.SSOProviderDisable.KeyReference = ""
			case "rate":
				c.HTTPRate = nil
			case "origins":
				c.HTTPSSOProviderDisable.Origins = nil
			case "cookie-transport":
				c.PasswordSignin.Native.Transport = password.BearerSignin
			case "discovery-profile":
				c.ProviderDiscovery = &ProviderDiscoveryConfiguration{}
			case "workload-profile":
				c.OAuthWorkload = &OAuthWorkloadConfiguration{}
			case "standalone-passkey":
				c.Passkey = &PasskeyConfiguration{Standalone: &PasskeyStandaloneConfiguration{}}
			case "empty-protocol":
				c.SSOProviderDisable.Protocol = ""
			case "saml-protocol":
				c.SSOProviderDisable.Protocol = "saml"
			case "protocol-alias":
				c.SSOProviderDisable.Protocol = "OIDC"
			}
			if err := validateSSOProviderDisableSelection(c); err == nil {
				t.Fatal("incomplete or incompatible disable selection was accepted")
			}
		})
	}
}

func TestSSOProviderDisableRejectsForeignBrowserBeforeNativeAccess(t *testing.T) {
	s := &ssoProviderDisableState{scope: *providerDisableSelectionConfiguration().SSOProviderDisable}
	for _, browser := range []ssohttp.ProviderDisableBrowser{
		{TenantID: "foreign", Network: netip.MustParseAddr("127.0.0.1")},
		{TenantID: "tenant-a"},
	} {
		out, err := s.DisableProvider(t.Context(), browser, sso.ProviderDisableRequest{})
		if !errors.Is(err, sso.ErrForbidden) || out.Disabled || out.Deleted || out.ActiveTransactionCount != 0 || out.Completion.Binding.CommandID != "" {
			t.Fatal("foreign or unmapped browser reached native provider access", err)
		}
	}
}
