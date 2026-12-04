package oauthserverhttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func oidcReadPairwisePolicy(t *testing.T, c *oidc.Config) {
	t.Helper()
	keys, err := keyring.New(map[string][]byte{"subject-fixture": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := envelope.NewContext(map[string]string{
		"profile": "golib.oidc.pairwise-key.v1", "issuer": c.Issuer.String(), "environment": "test",
		"policy_id": "subjects", "policy_version": "1", "key_version": "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	material := [32]byte{1, 2, 3}
	defer clear(material[:])
	sealed, err := cipher.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: material[:], KeyReference: "subject-fixture", Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	c.SubjectPolicy, err = oidc.NewSubjectPolicy(t.Context(), oidc.SubjectPolicyConfig{
		Issuer: c.Issuer, Environment: "test", PolicyID: "subjects", PolicyVersion: 1, ActiveKeyVersion: 1,
		Keys: []oidc.SubjectKeyEnvelope{{Version: 1, Envelope: wire}},
	}, cipher)
	if err != nil {
		t.Fatal(err)
	}
}

func assertOIDCReadSubjectDiscovery(t *testing.T, c OIDCReadFeatureConfig, feature identityhttp.Feature, want []string) {
	t.Helper()
	native, err := c.Service.Discovery(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(native.SubjectTypesSupported, want) {
		t.Fatal("native fixture did not select the expected subject policy")
	}
	features := append(slices.Clone(c.ProtocolFeatures), feature)
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: features})
	if err != nil {
		t.Fatal(err)
	}
	handler, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "OIDC subject selection", Version: "1"},
	}, ops, nil)
	if err != nil {
		t.Fatal("selected OIDC discovery did not compose with its canonical siblings", err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, oidcReadRequest("discovery-oidc", ""))
	if w.Code != http.StatusOK {
		t.Fatal("selected OIDC discovery was not available", w.Code)
	}
	var projected struct {
		SubjectTypesSupported []string `json:"subject_types_supported"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &projected); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(projected.SubjectTypesSupported, want) {
		t.Fatal("HTTP discovery changed the native ordered subject types")
	}
	wantJSON, err := json.Marshal(native)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.Body.Bytes(), wantJSON) {
		t.Fatal("HTTP discovery synthesized or changed the native metadata")
	}
}

func TestPairwiseOIDCReadPreservesNativeSubjectDiscovery(t *testing.T) {
	c, store, keys, _ := oidcReadFixture(t, func(c *oidc.Config) { oidcReadPairwisePolicy(t, c) })
	before := keys.publications
	feature, err := NewPairwiseOIDCReadFeature(t.Context(), c)
	if err != nil {
		t.Fatal("explicit pairwise read selection rejected a genuine native subject policy", err)
	}
	assertOIDCReadSubjectDiscovery(t, c, feature, []string{"public", "pairwise"})
	if keys.publications != before || store.reads != 0 {
		t.Fatal("pairwise discovery selection performed key publication or a bearer read")
	}
}

func TestPairwiseOIDCReadRequiresNativeSubjectPolicy(t *testing.T) {
	c, _, _, _ := oidcReadFixture(t)
	feature, err := NewPairwiseOIDCReadFeature(t.Context(), c)
	if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
		t.Fatal("explicit pairwise read selection accepted a public-only child or returned a partial feature")
	}
}

func TestOIDCReadDefaultRemainsPublicOnlyWithPairwiseAvailable(t *testing.T) {
	public, _, _, _ := oidcReadFixture(t)
	feature, err := NewOIDCReadFeature(t.Context(), public)
	if err != nil {
		t.Fatal("default public-only read selection changed", err)
	}
	assertOIDCReadSubjectDiscovery(t, public, feature, []string{"public"})

	pairwise, _, _, _ := oidcReadFixture(t, func(c *oidc.Config) { oidcReadPairwisePolicy(t, c) })
	feature, err = NewOIDCReadFeature(t.Context(), pairwise)
	if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
		t.Fatal("default read selection silently admitted pairwise subjects or returned a partial feature")
	}
}
