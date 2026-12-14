package reference

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-identity/password"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type selectionOnlyProviderCredentialsAuthorization struct{}

func (*selectionOnlyProviderCredentialsAuthorization) ObserveProviderCredentialsAuthorization(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderCredentialsAuthorizationEvidence, error) {
	panic("configuration selection must not evaluate policy")
}

func providerCredentialsSelectionConfiguration() StoreConfiguration {
	c := StoreConfiguration{
		Session: &SessionConfiguration{}, OTP: &OTPSendConfiguration{}, PasswordSignin: &PasswordSigninConfiguration{}, Organization: &OrganizationConfiguration{},
		SSOProviderCredentials: &SSOProviderCredentialsConfiguration{TenantID: "tenant-a", OrganizationID: "org-a", PolicyID: "provider-credentials", KeyReference: "envelope", IngressKeyID: "ingress", MaximumReferenceLifetime: time.Minute, Authorization: &selectionOnlyProviderCredentialsAuthorization{}},
	}
	c.PasswordSignin.Native.Transport = password.CookieSignin
	return c
}

func TestSSOProviderCredentialsSelection(t *testing.T) {
	t.Run("native credentials need no provider enablement or HTTP selection", func(t *testing.T) {
		if err := validateSSOProviderCredentialsSelection(providerCredentialsSelectionConfiguration()); err != nil {
			t.Fatal("finite native credentials selection required an unrelated feature", err)
		}
	})
	t.Run("unselected composition acquires nothing", func(t *testing.T) {
		state, err := composeSSOProviderCredentials(StoreConfiguration{}, ReferenceDependencies{}, nil, nil, nil)
		if err != nil || state != nil {
			t.Fatal("unselected credentials composition acquired native resources", err)
		}
	})
	for _, missing := range []string{"session", "request-custody", "password-profile", "organization", "authority", "typed-nil-authority", "tenant", "organization-id", "policy-id", "envelope-key", "ingress-key", "reference-lifetime", "cookie-transport", "discovery-profile", "workload-profile", "standalone-passkey"} {
		t.Run(missing, func(t *testing.T) {
			c := providerCredentialsSelectionConfiguration()
			switch missing {
			case "session":
				c.Session = nil
			case "request-custody":
				c.OTP = nil
			case "password-profile":
				c.PasswordSignin = nil
			case "organization":
				c.Organization = nil
			case "authority":
				c.SSOProviderCredentials.Authorization = nil
			case "typed-nil-authority":
				var owner *selectionOnlyProviderCredentialsAuthorization
				c.SSOProviderCredentials.Authorization = owner
			case "tenant":
				c.SSOProviderCredentials.TenantID = ""
			case "organization-id":
				c.SSOProviderCredentials.OrganizationID = ""
			case "policy-id":
				c.SSOProviderCredentials.PolicyID = ""
			case "envelope-key":
				c.SSOProviderCredentials.KeyReference = ""
			case "ingress-key":
				c.SSOProviderCredentials.IngressKeyID = ""
			case "reference-lifetime":
				c.SSOProviderCredentials.MaximumReferenceLifetime = 0
			case "cookie-transport":
				c.PasswordSignin.Native.Transport = password.BearerSignin
			case "discovery-profile":
				c.ProviderDiscovery = &ProviderDiscoveryConfiguration{}
			case "workload-profile":
				c.OAuthWorkload = &OAuthWorkloadConfiguration{}
			case "standalone-passkey":
				c.Passkey = &PasskeyConfiguration{Standalone: &PasskeyStandaloneConfiguration{}}
			}
			if err := validateSSOProviderCredentialsSelection(c); err == nil {
				t.Fatal("incomplete or incompatible credentials selection was accepted")
			}
		})
	}
}

func TestSSOProviderCredentialsRejectsForeignBrowserBeforeNativeAccess(t *testing.T) {
	s := &ssoProviderCredentialsState{scope: *providerCredentialsSelectionConfiguration().SSOProviderCredentials}
	for _, browser := range []ssohttp.ProviderCredentialsRotateBrowser{
		{TenantID: "foreign", Network: netip.MustParseAddr("127.0.0.1")},
		{TenantID: "tenant-a"},
	} {
		out, err := s.RotateProviderCredentials(t.Context(), browser, ssohttp.ProviderCredentialsRotateRequest{})
		if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(out, sso.ProviderCredentialsRotateResult{}) {
			t.Fatal("foreign or unmapped browser reached native credential access", err)
		}
	}
}

func TestSSOProviderCredentialsIngressPreservesOriginalAuthenticatedBinding(t *testing.T) {
	raw := make([]byte, envelope.DataKeySize)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"ingress": raw})
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	s := &ssoProviderCredentialsState{scope: *providerCredentialsSelectionConfiguration().SSOProviderCredentials, crypto: crypto, protocol: "oidc", provider: ssopg.ProviderServiceConfig{MaximumDuration: time.Second}}
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := sso.CredentialReferenceContext{TenantID: "tenant-a", OrganizationID: "org-a", ProviderID: "provider-a", Protocol: "oidc", Purpose: "client-secret", Generation: 2, ProviderVersion: 4, Audience: "identity.sso.provider.credentials-rotate", EnvelopeKeyID: "ingress", IssuedAt: now.Add(-2 * time.Minute), ExpiresAt: now.Add(-time.Minute)}
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 32)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: plain, KeyReference: binding.EnvelopeKeyID, Context: aad})
	clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	reference, err := s.ParseProviderCredentialReference(t.Context(), wire, binding)
	if err != nil || reference.Context() != binding || !errors.Is(reference.ValidateAt(now), sso.ErrForbidden) {
		t.Fatal("ingress did not preserve the exact authenticated original binding", err)
	}
	for _, otherScope := range []string{"tenant", "organization", "protocol", "key", "lifetime"} {
		t.Run(otherScope, func(t *testing.T) {
			other := binding
			switch otherScope {
			case "tenant":
				other.TenantID = "tenant-b"
			case "organization":
				other.OrganizationID = "org-b"
			case "protocol":
				other.Protocol = "oauth2"
			case "key":
				other.EnvelopeKeyID = "another-key"
			case "lifetime":
				other.ExpiresAt = other.ExpiresAt.Add(time.Microsecond)
			}
			out, err := s.ParseProviderCredentialReference(t.Context(), wire, other)
			if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(out, sso.EncryptedCredentialReference{}) {
				t.Fatal("ingress accepted a reference outside selected custody", err)
			}
		})
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.ParseProviderCredentialReference(cancelled, wire, binding); !errors.Is(err, context.Canceled) {
		t.Fatal("ingress ignored cancellation", err)
	}
}
