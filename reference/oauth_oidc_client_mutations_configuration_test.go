package reference

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestOAuthOIDCClientMutationsRejectInvalidSelectionBeforeComposition(t *testing.T) {
	for _, issuer := range []string{"basic", "public"} {
		t.Run(issuer, func(t *testing.T) {
			for _, test := range []struct {
				name   string
				change func(*StoreConfiguration, *OAuthOIDCClientMutationsConfiguration)
			}{
				{"no_operations", func(_ *StoreConfiguration, s *OAuthOIDCClientMutationsConfiguration) {
					*s = OAuthOIDCClientMutationsConfiguration{}
				}},
				{"no_issuer", func(c *StoreConfiguration, _ *OAuthOIDCClientMutationsConfiguration) {
					c.OAuthConfidentialOIDC, c.OAuthPublicOIDC = nil, nil
				}},
				{"both_issuers", func(c *StoreConfiguration, _ *OAuthOIDCClientMutationsConfiguration) {
					c.OAuthConfidentialOIDC, c.OAuthPublicOIDC = &OAuthConfidentialOIDCConfiguration{}, &OAuthPublicOIDCConfiguration{}
				}},
				{"no_https", func(c *StoreConfiguration, _ *OAuthOIDCClientMutationsConfiguration) {
					c.HTTPOAuthConfidentialOIDC, c.HTTPOAuthPublicOIDC = nil, nil
				}},
				{"opposite_https", func(c *StoreConfiguration, _ *OAuthOIDCClientMutationsConfiguration) {
					if issuer == "basic" {
						c.HTTPOAuthConfidentialOIDC, c.HTTPOAuthPublicOIDC = nil, &HTTPOAuthPublicOIDCConfiguration{}
					} else {
						c.HTTPOAuthPublicOIDC, c.HTTPOAuthConfidentialOIDC = nil, &HTTPOAuthConfidentialOIDCConfiguration{}
					}
				}},
				{"both_https", func(c *StoreConfiguration, _ *OAuthOIDCClientMutationsConfiguration) {
					c.HTTPOAuthConfidentialOIDC, c.HTTPOAuthPublicOIDC = &HTTPOAuthConfidentialOIDCConfiguration{}, &HTTPOAuthPublicOIDCConfiguration{}
				}},
				{"no_password_signin", func(c *StoreConfiguration, _ *OAuthOIDCClientMutationsConfiguration) { c.HTTPPasswordSignin = nil }},
				{"no_shared_rate", func(c *StoreConfiguration, _ *OAuthOIDCClientMutationsConfiguration) { c.HTTPRate = nil }},
			} {
				t.Run(test.name, func(t *testing.T) {
					c := StoreConfiguration{HTTPRate: &HTTPRateConfiguration{}, HTTPPasswordSignin: &HTTPPasswordSigninConfiguration{}}
					if issuer == "basic" {
						c.OAuthConfidentialOIDC, c.HTTPOAuthConfidentialOIDC = &OAuthConfidentialOIDCConfiguration{}, &HTTPOAuthConfidentialOIDCConfiguration{}
					} else {
						c.OAuthPublicOIDC, c.HTTPOAuthPublicOIDC = &OAuthPublicOIDCConfiguration{}, &HTTPOAuthPublicOIDCConfiguration{}
					}
					selection := OAuthOIDCClientMutationsConfiguration{Update: true, Delete: true}
					test.change(&c, &selection)
					_, err := ComposeStoresWithOAuthOIDCClientMutations(c, ReferenceDependencies{}, selection)
					var invalid identity.InvalidInputError
					if !errors.As(err, &invalid) || invalid.Field != "reference_oauth_oidc_client_mutations" {
						t.Fatalf("invalid selection must fail before acquiring graph dependencies: %v", err)
					}
					if c.HTTPRate != nil && c.HTTPRate.AtomicAdmission {
						t.Fatal("rejected selection modified the caller's shared rate configuration")
					}
				})
			}
		})
	}
}

func TestOAuthOIDCClientMutationsConfigurationDoesNotDiscloseSharedQuotaKey(t *testing.T) {
	selection := OAuthOIDCClientMutationsConfiguration{
		Update: true, Delete: true,
		OAuthOIDCClientCreateConfiguration: OAuthOIDCClientCreateConfiguration{AdminNamespace: "private-admin", AdminKey: [32]byte{91}},
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, selection); got != "reference.OAuthOIDCClientMutationsConfiguration(redacted)" {
			t.Fatal("formatting disclosed mutation selection or quota configuration")
		}
	}
	if wire, err := json.Marshal(selection); !errors.Is(err, session.ErrSecretSerialization) || wire != nil {
		t.Fatal("JSON serialization did not reject quota credentials")
	}
	if wire, err := selection.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) || wire != nil {
		t.Fatal("text serialization did not reject quota credentials")
	}
}
