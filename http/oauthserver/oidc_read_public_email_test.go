package oauthserverhttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

func oidcReadPublicEmailFixture(t *testing.T, changes ...func(*oidc.Config)) (OIDCReadFeatureConfig, *oidcReadStore, *oidcReadSigning, string) {
	t.Helper()
	selectEmail := []func(*oidc.Config){func(c *oidc.Config) { c.EmailUserInfo = true }}
	return oidcReadFixtureForProfile(t, []string{"email", "openid"}, transport.PublicCodeGrantProfile, append(selectEmail, changes...)...)
}

func TestPublicEmailOIDCReadRequiresItsExactNativeSelection(t *testing.T) {
	publicEmail, _, _, _ := oidcReadPublicEmailFixture(t)
	publicOpenID, _, _, _ := oidcReadFixtureForProfile(t, []string{"openid"}, transport.PublicCodeGrantProfile)
	confidentialEmail, _, _, _ := oidcReadEmailFixture(t)
	pairwise, _, _, _ := oidcReadPublicEmailFixture(t, func(c *oidc.Config) { oidcReadPairwisePolicy(t, c) })
	broader, _, _, _ := oidcReadFixtureForProfile(t, []string{"email", "openid", "profile"}, transport.PublicCodeGrantProfile, func(c *oidc.Config) {
		c.EmailUserInfo, c.ProfileUserInfo = true, true
	})
	for _, tc := range []struct {
		name   string
		config OIDCReadFeatureConfig
	}{
		{"openid-only", publicOpenID},
		{"Basic-only", confidentialEmail},
		{"pairwise", pairwise},
		{"broader-claims", broader},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feature, err := NewPublicEmailOIDCReadFeature(t.Context(), tc.config)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
				t.Fatal("public-email selection accepted an incompatible child or returned a partial feature")
			}
		})
	}
	for _, tc := range []struct {
		name string
		new  func() (identityhttp.Feature, error)
	}{
		{"public-openid", func() (identityhttp.Feature, error) { return NewPublicOIDCReadFeature(t.Context(), publicEmail) }},
		{"confidential-email", func() (identityhttp.Feature, error) { return NewEmailOIDCReadFeature(t.Context(), publicEmail) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			feature, err := tc.new()
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
				t.Fatal("another read selection silently admitted the public-email profile")
			}
		})
	}
	if _, err := NewPublicOIDCReadFeature(t.Context(), publicOpenID); err != nil {
		t.Fatal("public-openid selection no longer accepts its original native profile", err)
	}
	if _, err := NewEmailOIDCReadFeature(t.Context(), confidentialEmail); err != nil {
		t.Fatal("confidential-email selection no longer accepts its original native profile", err)
	}
}

func TestPublicEmailOIDCReadPreservesNativeMetadataAndBearerClaims(t *testing.T) {
	c, store, keys, bearer := oidcReadPublicEmailFixture(t)
	before := keys.publications
	feature, err := NewPublicEmailOIDCReadFeature(t.Context(), c)
	if err != nil {
		t.Fatal("public-email selection rejected the matching native child", err)
	}
	if len(feature.Operations()) != 3 {
		t.Fatal("public-email selection did not select exactly discovery, JWKS and UserInfo")
	}
	if _, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}}); err == nil {
		t.Fatal("public-email reads lost their selected protocol dependency")
	}
	features := append(slices.Clone(c.ProtocolFeatures), feature)
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: features})
	if err != nil {
		t.Fatal(err)
	}
	handler, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Public-email OIDC selection", Version: "1"},
	}, ops, nil)
	if err != nil {
		t.Fatal("public-email reads did not compose with the selected protocol siblings", err)
	}
	if keys.publications != before || store.reads != 0 {
		t.Fatal("public-email construction or routing performed native publication or bearer reads")
	}
	metadata, err := c.Service.Discovery(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Service.Scopes().Scopes(), []string{"email", "openid"}) ||
		!slices.Equal(metadata.SubjectTypesSupported, []string{"public"}) ||
		!slices.Equal(metadata.TokenEndpointAuthMethodsSupported, []string{"client_secret_basic", "none"}) ||
		!slices.Equal(metadata.RevocationEndpointAuthMethodsSupported, metadata.TokenEndpointAuthMethodsSupported) ||
		metadata.IntrospectionEndpoint != "" || metadata.EndSessionEndpoint != "" {
		t.Fatal("native metadata does not describe the exact public-email profile")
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
			t.Fatal("HTTP public-email read changed the exact native projection", read.action, w.Code)
		}
		for _, op := range feature.Operations() {
			if op.Record.OperationID == "identity.oauth-server."+read.action {
				deviceWireResponse(t, op.Wire, w)
			}
		}
	}
	if keys.publications != before+1 || store.reads != 0 {
		t.Fatal("public-email discovery/JWKS changed the sole native key-publication boundary")
	}
	var info identityhttp.OperationDescriptor
	for _, op := range feature.Operations() {
		if op.Record.OperationID == "identity.oauth-server.userinfo" {
			info = op
		}
	}
	if info.Wire == nil {
		t.Fatal("public-email UserInfo has no wire contract")
	}
	assertOIDCReadEmailSuccessSchema(t, info.Wire)
	var exported struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &exported); err != nil {
		t.Fatal(err)
	}
	assertOIDCReadEmailSuccessSchema(t, &identityhttp.WireOperation{Definition: exported.Paths["/oauth2/userinfo"]["get"]})

	// The native bearer port supplies trusted consent and identifier custody;
	// durable token and consent authority are covered by native integration.
	source := store.source
	for _, tc := range []struct {
		name     string
		scopes   []string
		verified bool
	}{
		{"verified-email", []string{"email", "openid"}, true},
		{"pending-email", []string{"email", "openid"}, false},
		{"openid-only", []string{"openid"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store.source = source
			store.source.Scopes = tc.scopes
			verification := identity.Verification{IdentifierID: "email", State: identity.VerificationPending, Version: 1}
			if tc.verified {
				verification.State, verification.VerifiedAt = identity.VerificationVerified, c.Rate.Now().Add(-time.Minute)
			}
			const email = "selected@example.test"
			store.source.Identifiers = &identity.IdentifierState{
				User: identity.User{ID: source.UserID, TenantID: source.TenantID, Status: identity.StatusActive, Version: 1}, AuthorityVersion: 1,
				Identifiers:   []identity.Identifier{{ID: "email", UserID: source.UserID, Kind: identity.IdentifierEmail, CanonicalValue: email, Verified: tc.verified, Version: 1}},
				Verifications: []identity.Verification{verification},
			}
			want := oidc.UserInfo{Subject: source.ExpectedSubject}
			if slices.Contains(tc.scopes, "email") {
				want.Email, want.EmailVerified = email, &tc.verified
			}
			wantBody, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			reads := store.reads
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer))
			if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), wantBody) {
				t.Fatal("HTTP changed selected native public-email claims or their omission", w.Code)
			}
			if store.reads != reads+1 || store.input.AccessToken != bearer {
				t.Fatal("public-email UserInfo did not delegate the original bearer to the native port")
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("public-email UserInfo changed cache or session policy")
			}
			deviceWireResponse(t, info.Wire, w)
		})
	}
	if keys.publications != before+1 {
		t.Fatal("public-email UserInfo published signing keys")
	}
}

func TestPublicEmailOIDCReadRejectsMissingOrMismatchedSiblings(t *testing.T) {
	c, _, _, _ := oidcReadPublicEmailFixture(t)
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
			feature, err := NewPublicEmailOIDCReadFeature(t.Context(), invalid)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
				t.Fatal("public-email discovery advertised an unmounted sibling or returned a partial feature")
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
			feature, err := NewPublicEmailOIDCReadFeature(t.Context(), invalid)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
				t.Fatal("public-email discovery advertised none authentication on a Basic-only sibling")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*oidc.Config)
	}{
		{"JWKS", func(c *oidc.Config) { c.JWKSURI = c.Issuer.String() + "/other-keys" }},
		{"UserInfo", func(c *oidc.Config) { c.UserInfoEndpoint = c.Issuer.String() + "/other-info" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid, _, _, _ := oidcReadPublicEmailFixture(t, tc.change)
			feature, err := NewPublicEmailOIDCReadFeature(t.Context(), invalid)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
				t.Fatal("public-email selection rewrote mismatched native metadata or returned a partial feature")
			}
		})
	}
}
