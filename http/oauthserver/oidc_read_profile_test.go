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
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

func oidcReadProfileFixture(t *testing.T, changes ...func(*oidc.Config)) (OIDCReadFeatureConfig, *oidcReadStore, *oidcReadSigning, string) {
	t.Helper()
	selectProfile := []func(*oidc.Config){func(c *oidc.Config) { c.ProfileUserInfo = true }}
	return oidcReadFixtureWithScopes(t, []string{"openid", "profile"}, append(selectProfile, changes...)...)
}

func TestProfileOIDCReadRequiresExactNativeProfileSelection(t *testing.T) {
	openid, _, _, _ := oidcReadFixture(t)
	feature, err := NewProfileOIDCReadFeature(t.Context(), openid)
	if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
		t.Fatal("profile selection accepted an openid-only child or returned a partial feature")
	}

	profile, _, _, _ := oidcReadProfileFixture(t)
	for _, constructor := range []struct {
		name string
		new  func() (identityhttp.Feature, error)
	}{
		{"default", func() (identityhttp.Feature, error) { return NewOIDCReadFeature(t.Context(), profile) }},
		{"email", func() (identityhttp.Feature, error) { return NewEmailOIDCReadFeature(t.Context(), profile) }},
		{"pairwise", func() (identityhttp.Feature, error) { return NewPairwiseOIDCReadFeature(t.Context(), profile) }},
	} {
		t.Run(constructor.name, func(t *testing.T) {
			feature, err := constructor.new()
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
				t.Fatal("another read selection silently admitted native profile claims")
			}
		})
	}

	email, _, _, _ := oidcReadEmailFixture(t)
	feature, err = NewProfileOIDCReadFeature(t.Context(), email)
	if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
		t.Fatal("profile selection admitted the distinct email child or returned a partial feature")
	}

	pairwise, _, _, _ := oidcReadProfileFixture(t, func(c *oidc.Config) { oidcReadPairwisePolicy(t, c) })
	feature, err = NewProfileOIDCReadFeature(t.Context(), pairwise)
	if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
		t.Fatal("profile selection admitted unselected pairwise subjects or returned a partial feature")
	}

	mixed, _, _, _ := oidcReadFixtureWithScopes(t, []string{"email", "openid", "profile"}, func(c *oidc.Config) {
		c.EmailUserInfo, c.ProfileUserInfo = true, true
	})
	feature, err = NewProfileOIDCReadFeature(t.Context(), mixed)
	if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
		t.Fatal("profile selection admitted a broader native claim profile or returned a partial feature")
	}
}

func TestProfileOIDCReadPreservesNativeDiscoveryJWKSAndBearerClaims(t *testing.T) {
	c, store, keys, bearer := oidcReadProfileFixture(t)
	before := keys.publications
	feature, err := NewProfileOIDCReadFeature(t.Context(), c)
	if err != nil {
		t.Fatal("explicit profile selection rejected the matching native child", err)
	}
	features := append(slices.Clone(c.ProtocolFeatures), feature)
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: features})
	if err != nil {
		t.Fatal(err)
	}
	handler, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "OIDC profile selection", Version: "1"},
	}, ops, nil)
	if err != nil {
		t.Fatal("profile reads did not compose with the existing protocol siblings", err)
	}
	if keys.publications != before || store.reads != 0 {
		t.Fatal("profile selection or routing performed native publication or bearer reads")
	}

	metadata, err := c.Service.Discovery(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Service.Scopes().Scopes(), []string{"openid", "profile"}) || !slices.Equal(metadata.SubjectTypesSupported, []string{"public"}) ||
		!slices.Contains(metadata.ScopesSupported, "profile") || !slices.Contains(metadata.ClaimsSupported, "name") ||
		slices.Contains(metadata.ClaimsSupported, "email") || slices.Contains(metadata.ClaimsSupported, "phone_number") {
		t.Fatal("fixture did not select the exact native name-only/public profile")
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
			t.Fatal("HTTP profile read changed the exact native projection", read.action, w.Code)
		}
		for _, op := range feature.Operations() {
			if op.Record.OperationID == "identity.oauth-server."+read.action {
				deviceWireResponse(t, op.Wire, w)
			}
		}
	}
	if keys.publications != before+1 || store.reads != 0 {
		t.Fatal("profile discovery/JWKS changed the sole native key-publication boundary")
	}

	var info identityhttp.OperationDescriptor
	for _, op := range feature.Operations() {
		if op.Record.OperationID == "identity.oauth-server.userinfo" {
			info = op
		}
	}
	if info.Wire == nil {
		t.Fatal("selected profile UserInfo has no wire contract")
	}
	assertOIDCReadProfileSuccessSchema(t, info.Wire.Definition)
	var exported struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &exported); err != nil {
		t.Fatal(err)
	}
	assertOIDCReadProfileSuccessSchema(t, exported.Paths["/oauth2/userinfo"]["get"])

	// This native port supplies trusted profile custody; PostgreSQL integration
	// separately proves token lookup, consent and the current primary snapshot.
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
				User: identity.User{ID: source.UserID, TenantID: source.TenantID, Status: identity.StatusActive, Version: 2},
				Profile: identity.UserProfile{
					ID: source.UserID, TenantID: source.TenantID, Name: tc.displayName, Version: 2,
				},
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
				t.Fatal("HTTP changed selected native UserInfo claims or their omission", w.Code)
			}
			if store.reads != reads+1 || store.input.AccessToken != bearer {
				t.Fatal("profile UserInfo did not delegate the exact bearer to the existing native port")
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("profile UserInfo changed cache or session policy")
			}
			deviceWireResponse(t, info.Wire, w)
		})
	}
	if keys.publications != before+1 {
		t.Fatal("profile UserInfo published signing keys")
	}
}

func assertOIDCReadProfileSuccessSchema(t *testing.T, definition []byte) {
	t.Helper()
	var operation struct {
		Responses map[string]struct {
			Content map[string]struct {
				Schema map[string]any `json:"schema"`
			} `json:"content"`
		} `json:"responses"`
	}
	if err := json.Unmarshal(definition, &operation); err != nil {
		t.Fatal(err)
	}
	text := map[string]any{"type": "string", "minLength": float64(1)}
	want := map[string]any{"oneOf": []any{
		map[string]any{"type": "object", "additionalProperties": false, "required": []any{"sub"}, "properties": map[string]any{"sub": text}},
		map[string]any{"type": "object", "additionalProperties": false, "required": []any{"sub", "name"}, "properties": map[string]any{"sub": text, "name": text}},
	}}
	if !reflect.DeepEqual(operation.Responses["200"].Content["application/json"].Schema, want) {
		t.Fatal("profile UserInfo must declare exactly the closed subject-only and native name variants")
	}
}
