//go:build integration

package reference_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/faustbrian/go-identity/reference"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

const referenceOIDCPairwiseRedirect = "https://other-rp.example/callback"
const referenceOIDCPairwisePolicy = "reference-pairwise-subjects"

func TestReferencePostgresManagedConfidentialOIDCPairwiseHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthConfidentialOIDCPairwise: true,
	})
}

func configureReferenceConfidentialOIDCPairwise(t *testing.T, c *reference.StoreConfiguration, keys *keyring.Provider) oidc.SubjectPolicyConfig {
	t.Helper()
	managed := c.OAuthConfidentialOIDC.Protocol.ManagedClients
	managed.Redirects = append(managed.Redirects, referenceOIDCPairwiseRedirect)
	registrations := make([]oauth.OIDCSubjectRegistration, 0, 2)
	for _, sector := range []string{"rp.example", "other-rp.example"} {
		registration, err := oauth.NewOIDCSubjectRegistration("pairwise", sector, referenceOIDCPairwisePolicy, 1)
		if err != nil {
			t.Fatal("construct trusted pairwise registration", err)
		}
		registrations = append(registrations, registration)
	}
	managed.PairwiseRegistrations = registrations
	return referencePairwiseSubjectPolicy(t, c.OAuthConfidentialOIDC.Protocol, keys)
}

func referencePairwiseSubjectPolicy(t *testing.T, protocol oauth.Config, keys *keyring.Provider) oidc.SubjectPolicyConfig {
	t.Helper()
	policy := oidc.SubjectPolicyConfig{
		Issuer: protocol.Issuer, Environment: protocol.Environment,
		PolicyID: referenceOIDCPairwisePolicy, PolicyVersion: 1, ActiveKeyVersion: 1,
	}
	cipher, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := envelope.NewContext(map[string]string{
		"profile": "golib.oidc.pairwise-key.v1", "issuer": policy.Issuer.String(), "environment": policy.Environment,
		"policy_id": policy.PolicyID, "policy_version": "1", "key_version": "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	var material [32]byte
	if _, err := rand.Read(material[:]); err != nil {
		t.Fatal("pairwise fixture entropy unavailable")
	}
	defer clear(material[:])
	sealed, err := cipher.Encrypt(t.Context(), envelope.EncryptRequest{
		Plaintext: material[:], KeyReference: "issue-envelope", Context: aad,
	})
	if err != nil {
		t.Fatal("encrypt dedicated pairwise subject key", err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	policy.Keys = []oidc.SubjectKeyEnvelope{{Version: 1, Envelope: wire}}
	return policy
}

func proveReferenceConfidentialOIDCPairwiseHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet,
	client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string,
) {
	t.Helper()
	admin, err := features.OAuthConfidentialOIDCAdministration()
	if err != nil {
		t.Fatal("selected pairwise OIDC administration unavailable", err)
	}
	if err := admin.InstallPairwiseSubjectKey(ctx); err != nil {
		t.Fatal("install encrypted pairwise subject key", err)
	}
	if err := admin.ActivatePairwiseSubjectKey(ctx); err != nil {
		t.Fatal("activate installed pairwise subject key", err)
	}
	issuer, err := url.Parse(origin)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" {
		t.Fatal("pairwise Reference proof requires its actual HTTPS issuer")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/.well-known/openid-configuration", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("read pairwise issuer HTTPS discovery")
	}
	wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || len(wire) > 16384 || response.StatusCode != http.StatusOK {
		t.Fatal("pairwise issuer discovery did not return a bounded complete successful response")
	}
	var discovery struct {
		Issuer                string   `json:"issuer"`
		AuthorizationEndpoint string   `json:"authorization_endpoint"`
		TokenEndpoint         string   `json:"token_endpoint"`
		JWKSURI               string   `json:"jwks_uri"`
		UserInfoEndpoint      string   `json:"userinfo_endpoint"`
		SubjectTypesSupported []string `json:"subject_types_supported"`
	}
	if json.Unmarshal(wire, &discovery) != nil || discovery.Issuer != origin ||
		discovery.AuthorizationEndpoint != origin+"/oauth2/authorize" || discovery.TokenEndpoint != origin+"/oauth2/token" ||
		discovery.JWKSURI != origin+"/.well-known/jwks.json" || discovery.UserInfoEndpoint != origin+"/oauth2/userinfo" ||
		!slices.Equal(discovery.SubjectTypesSupported, []string{"public", "pairwise"}) {
		t.Fatal("actual HTTPS discovery did not preserve the exact issuer routes and public plus pairwise subjects")
	}
	var metadata map[string]json.RawMessage
	if json.Unmarshal(wire, &metadata) != nil {
		t.Fatal("decode pairwise discovery metadata")
	}
	if _, selected := metadata["end_session_endpoint"]; selected {
		t.Fatal("pairwise subject selection implicitly advertised issuer logout")
	}
	registrations := c.OAuthConfidentialOIDC.Protocol.ManagedClients.PairwiseRegistrations
	if len(registrations) != 2 {
		t.Fatal("pairwise journey requires two exact trusted sector registrations")
	}
	first := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF,
		referenceConfidentialOIDCTrial{
			Label: "pairwise-first", Redirect: referenceOIDCRedirect, SubjectRegistration: &registrations[0], InitializeSigning: true,
		})
	second := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF,
		referenceConfidentialOIDCTrial{
			Label: "pairwise-second", Redirect: referenceOIDCPairwiseRedirect, SubjectRegistration: &registrations[1],
		})
	if first == "" || second == "" || first == second {
		t.Fatal("the same signed-in person did not receive distinct verified subjects for distinct registered RP sectors")
	}
}
