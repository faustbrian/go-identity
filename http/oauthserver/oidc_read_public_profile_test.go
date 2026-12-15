package oauthserverhttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

func oidcReadPublicProfileFixture(t *testing.T, changes ...func(*oidc.Config)) (OIDCReadFeatureConfig, *oidcReadStore, *oidcReadSigning, string) {
	t.Helper()
	selectProfile := []func(*oidc.Config){func(c *oidc.Config) { c.ProfileUserInfo = true }}
	return oidcReadFixtureForProfile(t, []string{"openid", "profile"}, transport.PublicCodeGrantProfile, append(selectProfile, changes...)...)
}

func TestPublicProfileOIDCReadRequiresItsExactNativeSelection(t *testing.T) {
	publicProfile, _, _, _ := oidcReadPublicProfileFixture(t)
	publicOpenID, _, _, _ := oidcReadFixtureForProfile(t, []string{"openid"}, transport.PublicCodeGrantProfile)
	publicEmail, _, _, _ := oidcReadPublicEmailFixture(t)
	confidentialProfile, _, _, _ := oidcReadProfileFixture(t)
	pairwise, _, _, _ := oidcReadPublicProfileFixture(t, func(c *oidc.Config) { oidcReadPairwisePolicy(t, c) })
	broader, _, _, _ := oidcReadFixtureForProfile(t, []string{"email", "openid", "profile"}, transport.PublicCodeGrantProfile, func(c *oidc.Config) {
		c.EmailUserInfo, c.ProfileUserInfo = true, true
	})
	for _, tc := range []struct {
		name   string
		config OIDCReadFeatureConfig
	}{
		{"openid-only", publicOpenID},
		{"email", publicEmail},
		{"Basic-only", confidentialProfile},
		{"pairwise", pairwise},
		{"broader-claims", broader},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feature, err := NewPublicProfileOIDCReadFeature(t.Context(), tc.config)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
				t.Fatal("public-profile selection accepted an incompatible child or returned a partial feature")
			}
		})
	}
	for _, tc := range []struct {
		name string
		new  func() (identityhttp.Feature, error)
	}{
		{"default", func() (identityhttp.Feature, error) { return NewOIDCReadFeature(t.Context(), publicProfile) }},
		{"public-openid", func() (identityhttp.Feature, error) { return NewPublicOIDCReadFeature(t.Context(), publicProfile) }},
		{"public-email", func() (identityhttp.Feature, error) { return NewPublicEmailOIDCReadFeature(t.Context(), publicProfile) }},
		{"confidential-profile", func() (identityhttp.Feature, error) { return NewProfileOIDCReadFeature(t.Context(), publicProfile) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feature, err := tc.new()
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
				t.Fatal("another read selection silently admitted the public-profile child")
			}
		})
	}
}

func TestPublicProfileOIDCReadPreservesNativeMetadataAndBearerClaims(t *testing.T) {
	c, store, keys, bearer := oidcReadPublicProfileFixture(t)
	before := keys.publications
	feature, err := NewPublicProfileOIDCReadFeature(t.Context(), c)
	if err != nil {
		t.Fatal("public-profile selection rejected the matching native child", err)
	}
	if len(feature.Operations()) != 3 {
		t.Fatal("public-profile selection must expose exactly discovery, JWKS and UserInfo")
	}
	if _, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}}); err == nil {
		t.Fatal("public-profile reads lost their selected protocol dependency")
	}
	features := append(slices.Clone(c.ProtocolFeatures), feature)
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: features})
	if err != nil {
		t.Fatal(err)
	}
	handler, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Public-profile OIDC selection", Version: "1"},
	}, ops, nil)
	if err != nil {
		t.Fatal("public-profile reads did not compose with the selected protocol siblings", err)
	}
	if keys.publications != before || store.reads != 0 {
		t.Fatal("public-profile construction or routing performed native publication or bearer reads")
	}
	metadata, err := c.Service.Discovery(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Service.Scopes().Scopes(), []string{"openid", "profile"}) ||
		!slices.Equal(metadata.SubjectTypesSupported, []string{"public"}) ||
		!slices.Equal(metadata.TokenEndpointAuthMethodsSupported, []string{"client_secret_basic", "none"}) ||
		!slices.Equal(metadata.RevocationEndpointAuthMethodsSupported, metadata.TokenEndpointAuthMethodsSupported) ||
		!slices.Contains(metadata.ClaimsSupported, "name") || slices.Contains(metadata.ClaimsSupported, "email") ||
		metadata.IntrospectionEndpoint != "" || metadata.EndSessionEndpoint != "" {
		t.Fatal("native metadata does not describe the exact public-profile selection")
	}
	wantMetadata, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	wantKeys, err := json.Marshal(oidc.JWKS{Keys: keys.keys})
	if err != nil {
		t.Fatal(err)
	}
	for _, read := range []struct {
		action string
		body   []byte
	}{
		{"discovery-oidc", wantMetadata},
		{"jwks", wantKeys},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, oidcReadRequest(read.action, ""))
		if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), read.body) {
			t.Fatal("HTTP changed the exact native public-profile projection", read.action, w.Code)
		}
		for _, op := range feature.Operations() {
			if op.Record.OperationID == "identity.oauth-server."+read.action {
				deviceWireResponse(t, op.Wire, w)
			}
		}
	}
	if keys.publications != before+1 || store.reads != 0 {
		t.Fatal("public-profile discovery/JWKS changed the native key-publication boundary")
	}
	var info identityhttp.OperationDescriptor
	for _, op := range feature.Operations() {
		if op.Record.OperationID == "identity.oauth-server.userinfo" {
			info = op
		}
	}
	if info.Wire == nil {
		t.Fatal("selected public-profile UserInfo has no wire contract")
	}
	assertOIDCReadProfileSuccessSchema(t, info.Wire.Definition)
	var exported struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &exported); err != nil {
		t.Fatal(err)
	}
	assertOIDCReadProfileSuccessSchema(t, exported.Paths["/oauth2/userinfo"]["get"])

	// This native port supplies trusted profile custody; durable token, consent
	// and current-profile authority remain the native PostgreSQL owner's contract.
	source := store.source
	for _, tc := range []struct {
		name        string
		scopes      []string
		displayName string
	}{
		{"current-name", []string{"openid", "profile"}, "Current display name"},
		{"updated-name", []string{"openid", "profile"}, "Updated display name"},
		{"missing-name", []string{"openid", "profile"}, ""},
		{"openid-only", []string{"openid"}, "Current display name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store.source = source
			store.source.Scopes = tc.scopes
			store.source.Profile = &identity.ProfileRecord{
				User:    identity.User{ID: source.UserID, TenantID: source.TenantID, Status: identity.StatusActive, Version: 2},
				Profile: identity.UserProfile{ID: source.UserID, TenantID: source.TenantID, Name: tc.displayName, Version: 2},
			}
			want := map[string]string{"sub": source.ExpectedSubject}
			if slices.Contains(tc.scopes, "profile") && tc.displayName != "" {
				want["name"] = tc.displayName
			}
			reads := store.reads
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer))
			var got map[string]string
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("HTTP changed selected native public-profile claims or their omission", w.Code)
			}
			if store.reads != reads+1 || store.input.AccessToken != bearer {
				t.Fatal("public-profile UserInfo did not delegate the original bearer to its native owner")
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("public-profile UserInfo changed cache or session policy")
			}
			deviceWireResponse(t, info.Wire, w)
		})
	}
	if keys.publications != before+1 {
		t.Fatal("public-profile UserInfo published signing keys")
	}
}

func TestPublicProfileOIDCReadRequiresMatchingProtocolSiblings(t *testing.T) {
	c, _, _, _ := oidcReadPublicProfileFixture(t)
	for _, action := range []string{"authorize", "token", "revoke"} {
		t.Run("missing-"+action, func(t *testing.T) {
			ops := c.ProtocolFeatures[0].Operations()
			ops = slices.DeleteFunc(ops, func(op identityhttp.OperationDescriptor) bool {
				return op.Record.OperationID == "identity.oauth-server."+action
			})
			sibling, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: c.ProtocolFeatures[0].ID(), Operations: ops})
			if err != nil {
				t.Fatal(err)
			}
			invalid := c
			invalid.ProtocolFeatures = []identityhttp.Feature{sibling}
			feature, err := NewPublicProfileOIDCReadFeature(t.Context(), invalid)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
				t.Fatal("public-profile discovery advertised an unmounted sibling or returned a partial feature")
			}
		})
	}
	for _, action := range []string{"token", "revoke"} {
		t.Run("Basic-only-"+action, func(t *testing.T) {
			ops := c.ProtocolFeatures[0].Operations()
			for i := range ops {
				if ops[i].Record.OperationID == "identity.oauth-server."+action {
					ops[i].Wire = transport.OperationWire(action, false, transport.ConfidentialCodeGrantProfile)
				}
			}
			sibling, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: c.ProtocolFeatures[0].ID(), Operations: ops})
			if err != nil {
				t.Fatal(err)
			}
			invalid := c
			invalid.ProtocolFeatures = []identityhttp.Feature{sibling}
			feature, err := NewPublicProfileOIDCReadFeature(t.Context(), invalid)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
				t.Fatal("public-profile discovery advertised none authentication on a Basic-only sibling")
			}
		})
	}
}
