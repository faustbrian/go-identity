package sessionhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type profileUpdateNative struct {
	input session.ProfileUpdateRequest
}

func (n *profileUpdateNative) ProfileUpdate(_ context.Context, input session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error) {
	n.input = input
	return identity.ProfileUpdateResult{
		CommandID: input.CommandID, CommitOutcome: identity.CommitOutcomeCommitted,
		User:                identity.UserProfile{ID: "user-a", TenantID: input.TenantID, Name: input.Name, Version: input.ExpectedVersion + 1},
		InvalidationVersion: input.ExpectedVersion + 1,
	}, nil
}

func TestProfileUpdateComposesAndServesSelectedCookieRequest(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	native := &profileUpdateNative{}
	feature, err := sessionhttp.NewProfileUpdateFeature(sessionhttp.ProfileUpdateConfig{
		Network: f.config.Network, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
		Sessions: f.config.Sessions, Native: native, Rate: f.config.Rate,
		Cookie: f.config.Cookie, Now: f.config.Now, MaximumDuration: f.config.MaximumDuration,
	})
	if err != nil {
		t.Fatal("construct profile update feature", err)
	}
	handler, _, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal("compose documented profile update", err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/profile/update", strings.NewReader(`{"expectedVersion":"2","name":"Updated"}`))
	baseline := request(f, true)
	req.Host, req.RemoteAddr, req.TLS = baseline.Host, baseline.RemoteAddr, baseline.TLS
	req.Header = baseline.Header.Clone()
	req.Header.Set("Origin", "https://tenant.example")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", strings.Repeat("A", 43))
	req.Header.Set("Idempotency-Key", adminStatusCommand)
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, req)
	var result struct {
		User                sessionhttp.ProfileView `json:"user"`
		InvalidationVersion uint64                  `json:"invalidationVersion,string"`
	}
	if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &result) != nil || result.User.ID != "user-a" || result.User.Name != "Updated" || result.InvalidationVersion != 3 {
		t.Fatal("selected profile update did not serve its safe result", out.Code)
	}
	if native.input.TenantID != "tenant-a" || native.input.CommandID != adminStatusCommand || native.input.ExpectedVersion != 2 || native.input.Name != "Updated" || native.input.Credential.Kind() != session.CredentialCookie {
		t.Fatal("profile update lost the original request binding")
	}
	if out.Header().Get("Cache-Control") != "no-store" || len(out.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("profile update changed credentials or allowed response caching")
	}
	native.input = session.ProfileUpdateRequest{}
	deniedRequest := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/profile/update", strings.NewReader(`{"expectedVersion":"2","name":"Updated"}`))
	deniedRequest.Host, deniedRequest.RemoteAddr, deniedRequest.TLS = req.Host, req.RemoteAddr, req.TLS
	deniedRequest.Header = req.Header.Clone()
	deniedRequest.Header.Set("Origin", "https://foreign.example")
	denied := httptest.NewRecorder()
	handler.ServeHTTP(denied, deniedRequest)
	if denied.Code != http.StatusForbidden || native.input.CommandID != "" {
		t.Fatal("foreign-origin profile update reached the native mutation", denied.Code)
	}
}
