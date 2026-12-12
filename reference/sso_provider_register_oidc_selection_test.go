package reference

import (
	"context"
	"net/url"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type registrationSelectionAuthority struct{}

func (*registrationSelectionAuthority) ObserveProviderRegistrationAuthorization(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	panic("registration configuration selection must not evaluate policy")
}

func staticOIDCRegistrationSelection() StoreConfiguration {
	c := StoreConfiguration{
		Session: &SessionConfiguration{}, OTP: &OTPSendConfiguration{},
		PasswordSignin: &PasswordSigninConfiguration{}, Organization: &OrganizationConfiguration{},
		SSOProviderRegisterOIDC: &SSOProviderRegisterOIDCConfiguration{
			TenantID: "tenant-a", OrganizationID: "org-a", PolicyID: "provider-register-oidc",
			KeyReference: "envelope", Authorization: &registrationSelectionAuthority{},
		},
	}
	c.PasswordSignin.Native.Transport = password.CookieSignin
	return c
}

func TestSSOProviderRegisterOIDCSelection(t *testing.T) {
	t.Run("native selection does not expose HTTP", func(t *testing.T) {
		if err := validateSSOProviderRegisterOIDCSelection(staticOIDCRegistrationSelection()); err != nil {
			t.Fatal("complete native-only registration selection was rejected", err)
		}
		server := Server{state: &storeState{features: &featureState{}}}
		for _, selected := range []*ssoProviderRegisterOIDCState{nil, {}} {
			server.state.features.ssoProviderRegisterOIDC = selected
			features, err := server.appendSSOProviderRegisterOIDCFeature(nil, identityhttp.NetworkConfig{})
			if err != nil || len(features) != 0 {
				t.Fatal("unselected registration exposed a browser endpoint", err)
			}
		}
	})
	t.Run("browser selection requires the native owner and shared quota", func(t *testing.T) {
		for _, omitNative := range []bool{false, true} {
			c := staticOIDCRegistrationSelection()
			if omitNative {
				c.SSOProviderRegisterOIDC = nil
			}
			c.HTTPSSOProviderRegisterOIDC = &HTTPSSOProviderRegisterOIDCConfiguration{
				Origins: []identityhttp.Origin{"https://identity.example.test"},
			}
			if err := validateSSOProviderRegisterOIDCSelection(c); err == nil {
				t.Fatal("browser registration admitted a missing native owner or shared quota", omitNative)
			}
		}
	})
	t.Run("typed nil owner cannot authorize registration", func(t *testing.T) {
		c := staticOIDCRegistrationSelection()
		var owner *registrationSelectionAuthority
		c.SSOProviderRegisterOIDC.Authorization = owner
		if err := validateSSOProviderRegisterOIDCSelection(c); err == nil {
			t.Fatal("typed nil registration owner was accepted")
		}
	})
}

type registrationSelectionResolver struct{}

func (*registrationSelectionResolver) ResolveOIDCRegistrationMetadata(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
	panic("registration configuration selection must not resolve metadata")
}

func TestSSOProviderRegisterOIDCDiscoverySelection(t *testing.T) {
	const issuer = "https://idp.example.test/issuer"
	source := url.URL{Scheme: "https", Host: "idp.example.test", Path: "/.well-known/openid-configuration"}
	var typedNil *registrationSelectionResolver
	for _, tc := range []struct {
		name     string
		issuer   string
		source   url.URL
		resolver ssopg.ProviderRegistrationMetadataResolver
		valid    bool
	}{
		{"default Golib resolver", issuer, source, nil, true},
		{"trusted resolver override", issuer, source, &registrationSelectionResolver{}, true},
		{"typed nil dependency", issuer, source, typedNil, false},
		{"empty issuer", "", source, nil, false},
		{"empty source", issuer, url.URL{}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := staticOIDCRegistrationSelection()
			c.SSOProviderRegisterOIDC.Discovery = &SSOProviderRegisterOIDCDiscoveryConfiguration{
				Issuer: tc.issuer, DiscoveryURL: tc.source, Resolver: tc.resolver,
			}
			err := validateSSOProviderRegisterOIDCSelection(c)
			if (err == nil) != tc.valid {
				t.Fatalf("valid discovery selection = %v, want %v (err %v)", err == nil, tc.valid, err)
			}
		})
	}
}
