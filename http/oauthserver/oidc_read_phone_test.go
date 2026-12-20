package oauthserverhttp

import (
	"encoding/json"
	"errors"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestPhoneOIDCReadFeatureAssemblesExactNativeProfile(t *testing.T) {
	c, store, _, bearer := oidcReadFixtureWithScopes(t, []string{"openid", "phone"}, func(c *oidc.Config) { c.PhoneUserInfo = true })
	feature, err := NewPhoneOIDCReadFeature(t.Context(), c)
	if err != nil {
		t.Fatal("selected native phone feature rejected", err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: append(slices.Clone(c.ProtocolFeatures), feature)})
	if err != nil {
		t.Fatal(err)
	}
	handler, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Phone issuer", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal("phone feature did not assemble with actual protocol siblings", err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer))
	if w.Code != http.StatusOK {
		t.Fatal("narrow native phone grant denied", w.Code)
	}
	var info identityhttp.OperationDescriptor
	for _, operation := range feature.Operations() {
		if operation.Record.OperationID == "identity.oauth-server.userinfo" {
			info = operation
		}
	}
	source := store.source
	for _, verified := range []bool{false, true} {
		store.source = source
		store.source.Scopes = []string{"openid", "phone"}
		verification := identity.Verification{IdentifierID: "phone", State: identity.VerificationPending, Version: 1}
		if verified {
			verification.State, verification.VerifiedAt = identity.VerificationVerified, c.Rate.Now().Add(-time.Minute)
		}
		store.source.Identifiers = &identity.IdentifierState{
			User: identity.User{ID: source.UserID, TenantID: source.TenantID, Status: identity.StatusActive, Version: 1}, AuthorityVersion: 1,
			Identifiers:   []identity.Identifier{{ID: "phone", UserID: source.UserID, Kind: identity.IdentifierPhone, CanonicalValue: "+12025550123", Verified: verified, Version: 1}},
			Verifications: []identity.Verification{verification},
		}
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, oidcReadRequest("userinfo", bearer))
		if w.Code != http.StatusOK {
			t.Fatal("consented native phone read denied", w.Code)
		}
		var claims map[string]any
		if json.Unmarshal(w.Body.Bytes(), &claims) != nil || claims["sub"] != source.ExpectedSubject {
			t.Fatal("phone UserInfo lost verified grant subject")
		}
		if verified {
			if len(claims) != 3 || claims["phone_number"] != "+12025550123" || claims["phone_number_verified"] != true {
				t.Fatal("verified native phone not projected")
			}
		} else if len(claims) != 1 {
			t.Fatal("pending phone disclosed claims")
		}
		deviceWireResponse(t, info.Wire, w)
	}
	openid, _, _, _ := oidcReadFixture(t)
	if feature, err := NewPhoneOIDCReadFeature(t.Context(), openid); !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
		t.Fatal("phone HTTP admitted openid-only native child")
	}
}
