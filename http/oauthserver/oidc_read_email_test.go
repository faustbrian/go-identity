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
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

func oidcReadEmailFixture(t *testing.T, changes ...func(*oidc.Config)) (OIDCReadFeatureConfig, *oidcReadStore, *oidcReadSigning, string) {
	t.Helper()
	selectEmail := []func(*oidc.Config){func(c *oidc.Config) { c.EmailUserInfo = true }}
	return oidcReadFixtureWithScopes(t, []string{"email", "openid"}, append(selectEmail, changes...)...)
}

func TestEmailOIDCReadRequiresExactNativeEmailSelection(t *testing.T) {
	openid, _, _, _ := oidcReadFixture(t)
	feature, err := NewEmailOIDCReadFeature(t.Context(), openid)
	if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
		t.Fatal("email selection accepted an openid-only child or returned a partial feature")
	}

	email, _, _, _ := oidcReadEmailFixture(t)
	feature, err = NewOIDCReadFeature(t.Context(), email)
	if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
		t.Fatal("default openid selection silently admitted native email claims")
	}

	pairwise, _, _, _ := oidcReadEmailFixture(t, func(c *oidc.Config) { oidcReadPairwisePolicy(t, c) })
	feature, err = NewEmailOIDCReadFeature(t.Context(), pairwise)
	if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
		t.Fatal("email selection admitted unselected pairwise subjects or returned a partial feature")
	}
}

func TestEmailOIDCReadPreservesNativeDiscoveryAndBearerClaims(t *testing.T) {
	c, store, keys, bearer := oidcReadEmailFixture(t)
	before := keys.publications
	feature, err := NewEmailOIDCReadFeature(t.Context(), c)
	if err != nil {
		t.Fatal("explicit email selection rejected the matching native child", err)
	}
	features := append(slices.Clone(c.ProtocolFeatures), feature)
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: features})
	if err != nil {
		t.Fatal(err)
	}
	handler, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: c.Network, HandlerTimeout: c.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "OIDC email selection", Version: "1"},
	}, ops, nil)
	if err != nil {
		t.Fatal("email reads did not compose with the existing protocol siblings", err)
	}
	if keys.publications != before || store.reads != 0 {
		t.Fatal("email selection or routing performed native publication or bearer reads")
	}
	metadata, err := c.Service.Discovery(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Service.Scopes().Scopes(), []string{"email", "openid"}) || !slices.Equal(metadata.SubjectTypesSupported, []string{"public"}) {
		t.Fatal("fixture did not select the exact native email/public profile")
	}
	wantMetadata, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, oidcReadRequest("discovery-oidc", ""))
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), wantMetadata) {
		t.Fatal("HTTP email discovery changed the exact native metadata", w.Code)
	}
	var info identityhttp.OperationDescriptor
	for _, op := range feature.Operations() {
		if op.Record.OperationID == "identity.oauth-server.discovery-oidc" {
			deviceWireResponse(t, op.Wire, w)
		}
		if op.Record.OperationID == "identity.oauth-server.userinfo" {
			info = op
		}
	}
	if info.Wire == nil {
		t.Fatal("selected email UserInfo has no wire contract")
	}
	assertOIDCReadEmailSuccessSchema(t, info.Wire)

	// This native port supplies trusted directory custody; PostgreSQL integration
	// separately proves token lookup, consent and durable identifier authority.
	source := store.source
	for _, tc := range []struct {
		name     string
		scopes   []string
		verified bool
		email    string
	}{
		{"verified-email", []string{"email", "openid"}, true, "verified@example.test"},
		{"pending-email", []string{"email", "openid"}, false, "pending@example.test"},
		{"openid-only", []string{"openid"}, true, "verified@example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store.source = source
			store.source.Scopes = tc.scopes
			now := c.Rate.Now()
			verification := identity.Verification{IdentifierID: "email", State: identity.VerificationPending, Version: 1}
			if tc.verified {
				verification.State, verification.VerifiedAt = identity.VerificationVerified, now.Add(-time.Minute)
			}
			store.source.Identifiers = &identity.IdentifierState{
				User: identity.User{ID: source.UserID, TenantID: source.TenantID, Status: identity.StatusActive, Version: 1}, AuthorityVersion: 1,
				Identifiers:   []identity.Identifier{{ID: "email", UserID: source.UserID, Kind: identity.IdentifierEmail, CanonicalValue: tc.email, Verified: tc.verified, Version: 1}},
				Verifications: []identity.Verification{verification},
			}
			want := oidc.UserInfo{Subject: source.ExpectedSubject}
			if slices.Contains(tc.scopes, "email") {
				want.Email, want.EmailVerified = tc.email, &tc.verified
			}
			wantBody, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			reads := store.reads
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer))
			if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), wantBody) {
				t.Fatal("HTTP changed selected native UserInfo claims or their omission", w.Code)
			}
			if store.reads != reads+1 || store.input.AccessToken != bearer {
				t.Fatal("email UserInfo did not delegate the exact bearer to the existing native port")
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("email UserInfo changed cache or session policy")
			}
			deviceWireResponse(t, info.Wire, w)
		})
	}
	if keys.publications != before {
		t.Fatal("discovery or email UserInfo published signing keys")
	}
}

func assertOIDCReadEmailSuccessSchema(t *testing.T, wire *identityhttp.WireOperation) {
	t.Helper()
	var operation struct {
		Responses map[string]struct {
			Content map[string]struct {
				Schema map[string]any `json:"schema"`
			} `json:"content"`
		} `json:"responses"`
	}
	if err := json.Unmarshal(wire.Definition, &operation); err != nil {
		t.Fatal(err)
	}
	text := map[string]any{"type": "string", "minLength": float64(1)}
	want := map[string]any{"oneOf": []any{
		map[string]any{"type": "object", "additionalProperties": false, "required": []any{"sub"}, "properties": map[string]any{"sub": text}},
		map[string]any{"type": "object", "additionalProperties": false, "required": []any{"sub", "email", "email_verified"}, "properties": map[string]any{
			"sub": text, "email": text, "email_verified": map[string]any{"type": "boolean"},
		}},
	}}
	if !reflect.DeepEqual(operation.Responses["200"].Content["application/json"].Schema, want) {
		t.Fatal("email UserInfo must declare exactly the closed subject-only and native email/boolean variants")
	}
}
