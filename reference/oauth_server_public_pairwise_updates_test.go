package reference

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

func TestOAuthPublicPairwiseClientUpdatesRequireExactExplicitProfile(t *testing.T) {
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	scopes, _ := oauth.NewOIDCScopeCatalog([]string{"openid"})
	registered, _ := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	for _, variant := range []string{"selected", "unselected", "without-updates", "without-registration", "claims", "dynamic-registration"} {
		t.Run(variant, func(t *testing.T) {
			p := oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Clock: clock.System{}, Issuer: issuer, MaximumDuration: time.Second, OIDCScopes: scopes,
				ManagedClients: &oauth.ManagedClientPolicy{PublicClients: true, PublicOIDC: true, PublicOIDCUpdates: true, PublicPairwiseRegistrations: []oauth.OIDCSubjectRegistration{registered}},
				Discovery:      oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer.String() + "/oauth2/authorize", TokenEndpoint: issuer.String() + "/oauth2/token", RevocationEndpoint: issuer.String() + "/oauth2/revoke"}}
			// The published root selector is consumed through its public wire
			// shape so the old pin can expose a behavioral, rather than build, red.
			if err := json.Unmarshal([]byte(`{"PublicPairwiseUpdates":true}`), p.ManagedClients); err != nil {
				t.Fatal(err)
			}
			updates, registration := true, false
			switch variant {
			case "unselected":
				if err := json.Unmarshal([]byte(`{"PublicPairwiseUpdates":false}`), p.ManagedClients); err != nil {
					t.Fatal(err)
				}
			case "without-updates":
				p.ManagedClients.PublicOIDCUpdates, updates = false, false
			case "without-registration":
				p.ManagedClients.PublicPairwiseRegistrations = nil
			case "claims":
				p.ManagedClients.PublicOIDCScopes = []string{"openid", "email"}
			case "dynamic-registration":
				p.ManagedClients.DynamicRegistration = &oauth.DynamicRegistrationPolicy{}
				registration = true
			}
			got := validReferencePublicOIDCProtocol(p, 2*time.Second, false, confidentialOIDCSubjectOnly, updates, registration, true)
			if got != (variant == "selected") {
				t.Fatalf("public pairwise update profile eligible = %t, want %t", got, variant == "selected")
			}
		})
	}
}

func TestOAuthPublicPairwiseClientUpdatesKeepOrdinaryPublicAndNativePairwiseSeparate(t *testing.T) {
	issuer, _ := oauth.NewIssuer("https://issuer.example")
	scopes, _ := oauth.NewOIDCScopeCatalog([]string{"openid"})
	p := oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Clock: clock.System{}, Issuer: issuer, MaximumDuration: time.Second, OIDCScopes: scopes,
		ManagedClients: &oauth.ManagedClientPolicy{PublicClients: true, PublicOIDC: true},
		Discovery:      oauth.DiscoveryConfig{Enabled: true, AuthorizationEndpoint: issuer.String() + "/oauth2/authorize", TokenEndpoint: issuer.String() + "/oauth2/token", RevocationEndpoint: issuer.String() + "/oauth2/revoke"}}
	if !validReferencePublicOIDCProtocol(p, 2*time.Second, false, confidentialOIDCSubjectOnly, false, false, false) {
		t.Fatal("ordinary public issuer profile changed")
	}
	registered, _ := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subjects", 1)
	p.ManagedClients.PublicPairwiseRegistrations = []oauth.OIDCSubjectRegistration{registered}
	if validReferencePublicOIDCProtocol(p, 2*time.Second, false, confidentialOIDCSubjectOnly, false, false, false) {
		t.Fatal("ordinary public issuer implicitly selected pairwise subject custody")
	}
	if !validReferencePublicOIDCProtocol(p, 2*time.Second, false, confidentialOIDCSubjectOnly, false, false, true) {
		t.Fatal("native public pairwise issuer required client-update selection")
	}
	if validReferencePublicOIDCProtocol(p, 2*time.Second, false, confidentialOIDCSubjectOnly, true, false, true) {
		t.Fatal("public pairwise issuer implicitly selected client replacement")
	}
}

func TestOAuthPublicPairwiseClientUpdatesRejectMissingGraphBeforeIO(t *testing.T) {
	_, err := ComposeStoresWithOAuthServerPublicPairwiseClientUpdates(StoreConfiguration{}, ReferenceDependencies{}, oidc.SubjectPolicyConfig{}, OAuthOIDCClientCreateConfiguration{})
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "reference_oauth_public_pairwise_client_updates" {
		t.Fatal("missing update graph did not fail before acquiring dependencies", err)
	}
	_, err = ComposeStoresWithOAuthPublicOIDCPairwise(StoreConfiguration{}, ReferenceDependencies{}, oidc.SubjectPolicyConfig{})
	if !errors.As(err, &invalid) || invalid.Field != "reference_oauth_public_oidc_pairwise" {
		t.Fatal("missing pairwise graph did not fail before acquiring dependencies", err)
	}
}
