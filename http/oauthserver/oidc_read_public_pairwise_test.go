package oauthserverhttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

func oidcReadPublicPairwiseFixture(t *testing.T) (OIDCReadFeatureConfig, *oidcReadStore, *oidcReadSigning, string) {
	t.Helper()
	return oidcReadFixtureForProfile(t, []string{"openid"}, transport.PublicCodeGrantProfile,
		func(c *oidc.Config) { oidcReadPairwisePolicy(t, c) })
}

func TestPublicPairwiseOIDCReadPreservesNativeDiscoveryAndBearerSubject(t *testing.T) {
	c, store, keys, bearer := oidcReadPublicPairwiseFixture(t)
	before := keys.publications
	feature, err := NewPublicPairwiseOIDCReadFeature(t.Context(), c)
	if err != nil {
		t.Fatal("explicit public-pairwise read selection rejected matching native metadata", err)
	}
	assertOIDCReadSubjectDiscovery(t, c, feature, []string{"public", "pairwise"})
	if keys.publications != before || store.reads != 0 {
		t.Fatal("discovery selected new key publication or bearer resolution")
	}
	if len(feature.Operations()) != 3 {
		t.Fatal("public-pairwise reads must expose exactly discovery, JWKS and UserInfo")
	}
	if _, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}}); err == nil {
		t.Fatal("read feature lost its selected protocol dependency")
	}

	// This child supports both subject types. Its configured default client
	// retains the original native subject; pairwise grant custody is proved by
	// the native owner's integration fixture, not synthesized by HTTP tests.
	originalSubject := store.source.ExpectedSubject
	for _, op := range feature.Operations() {
		if op.Record.OperationID != "identity.oauth-server.userinfo" {
			continue
		}
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer))
		var info map[string]string
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &info) != nil || len(info) != 1 || info["sub"] != originalSubject {
			t.Fatal("public-pairwise UserInfo changed the native stable subject", w.Code)
		}
		if store.reads != 1 || store.input.AccessToken != bearer || keys.publications != before {
			t.Fatal("UserInfo changed the original native bearer or signing owner")
		}
		deviceWireResponse(t, op.Wire, w)
		store.err = oauth.ErrAccessDenied
		w = httptest.NewRecorder()
		op.Handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer))
		if w.Code != http.StatusUnauthorized {
			t.Fatal("UserInfo admitted a bearer denied by the native owner", w.Code)
		}
		return
	}
	t.Fatal("selected public-pairwise UserInfo operation missing")
}

func TestPublicPairwiseOIDCReadRequiresExactNativeAndMountedProfile(t *testing.T) {
	public, _, _, _ := oidcReadFixtureForProfile(t, []string{"openid"}, transport.PublicCodeGrantProfile)
	confidential, _, _, _ := oidcReadFixture(t, func(c *oidc.Config) { oidcReadPairwisePolicy(t, c) })
	email, _, _, _ := oidcReadPublicEmailFixture(t)
	wrongSiblings, _, _, _ := oidcReadPublicPairwiseFixture(t)
	wrongSiblings.ProtocolFeatures = confidential.ProtocolFeatures
	for _, tc := range []struct {
		name   string
		config OIDCReadFeatureConfig
	}{
		{"public-only", public},
		{"Basic-only", confidential},
		{"email", email},
		{"missing-none-siblings", wrongSiblings},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feature, err := NewPublicPairwiseOIDCReadFeature(t.Context(), tc.config)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
				t.Fatal("public-pairwise selection admitted an incompatible child or partial feature")
			}
		})
	}
	pairwise, _, _, _ := oidcReadPublicPairwiseFixture(t)
	for _, tc := range []struct {
		name  string
		build func() (identityhttp.Feature, error)
	}{
		{"ordinary-public", func() (identityhttp.Feature, error) { return NewPublicOIDCReadFeature(t.Context(), pairwise) }},
		{"confidential-pairwise", func() (identityhttp.Feature, error) { return NewPairwiseOIDCReadFeature(t.Context(), pairwise) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feature, err := tc.build()
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
				t.Fatal("existing read selection silently admitted the new public-pairwise profile")
			}
		})
	}
}
