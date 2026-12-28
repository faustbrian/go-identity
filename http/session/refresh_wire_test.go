package sessionhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// The opt-in refresh operation documents exactly its cookie-only contract:
// POST /v1/session/refresh with Origin and X-CSRF-Token, an expectedVersion
// body, the session cookie as its only security scheme, and credential-free
// responses whose replacement credentials travel only in Set-Cookie.
func TestRefreshOperationDocumentsItsCookieOnlyContract(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	lookup, _ := session.NewDigestKey(1, make([]byte, 32))
	csrfKey, _ := session.NewCSRFKey(1, make([]byte, 32))
	cookie, _ := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_csrf", SameSite: http.SameSiteLaxMode})
	config := sessionhttp.RefreshConfig{
		GetConfig: f.config,
		Executor: refreshExecution(func(context.Context, session.RotationRequest) (session.RotationExecution, error) {
			t.Fatal("documenting the operation executed a rotation")
			return session.RotationExecution{}, nil
		}),
		Rotation: session.RotationConfig{PolicyID: "session-self", PolicyVersion: 1, MaximumDuration: time.Second, LookupKey: lookup, TokenSize: 32, Cookie: f.config.Cookie},
		CSRFKey:  csrfKey, CSRFKeys: []session.CSRFKey{csrfKey}, CSRFCookie: cookie,
		TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
	}
	op, err := sessionhttp.NewRefreshOperation(config)
	if err != nil {
		t.Fatal(err)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/session", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	_, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	body := doc.JSON()
	var document struct {
		Paths map[string]map[string]struct {
			OperationID string             `json:"operationId"`
			Security    []map[string][]any `json:"security"`
			Parameters  []struct {
				Name     string `json:"name"`
				In       string `json:"in"`
				Required bool   `json:"required"`
			} `json:"parameters"`
			RequestBody struct {
				Required bool `json:"required"`
				Content  map[string]struct {
					Schema struct {
						Required             []string `json:"required"`
						AdditionalProperties *bool    `json:"additionalProperties"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
			Responses map[string]struct {
				Headers map[string]any `json:"headers"`
			} `json:"responses"`
		} `json:"paths"`
		Components struct {
			SecuritySchemes map[string]struct {
				Type string `json:"type"`
				In   string `json:"in"`
				Name string `json:"name"`
			} `json:"securitySchemes"`
		} `json:"components"`
	}
	if json.Unmarshal(body, &document) != nil {
		t.Fatal("OpenAPI document is not JSON")
	}
	post, ok := document.Paths["/v1/session/refresh"]["post"]
	if !ok || len(document.Paths) != 1 || len(document.Paths["/v1/session/refresh"]) != 1 || post.OperationID != "identity.session.refresh" {
		t.Fatal("refresh is not documented as exactly POST /v1/session/refresh", string(body))
	}
	if len(post.Security) != 1 || len(post.Security[0]) != 1 || post.Security[0]["RefreshSessionCookie"] == nil {
		t.Fatal("refresh does not require only the session cookie", post.Security)
	}
	scheme := document.Components.SecuritySchemes["RefreshSessionCookie"]
	if scheme.Type != "apiKey" || scheme.In != "cookie" || scheme.Name != "__Host-identity_session" {
		t.Fatal("session cookie security scheme is not the configured cookie", scheme)
	}
	headers := map[string]bool{}
	for _, p := range post.Parameters {
		if p.In == "header" && p.Required {
			headers[p.Name] = true
		}
	}
	if !headers["Origin"] || !headers["X-CSRF-Token"] {
		t.Fatal("refresh does not require Origin and the synchronizer header", post.Parameters)
	}
	schema := post.RequestBody.Content["application/json"].Schema
	if !post.RequestBody.Required || len(schema.Required) != 1 || schema.Required[0] != "expectedVersion" || schema.AdditionalProperties == nil || *schema.AdditionalProperties {
		t.Fatal("refresh body is not a closed expectedVersion object", schema)
	}
	for _, status := range []string{"200", "400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		if _, ok := post.Responses[status]; !ok {
			t.Fatal("refresh response not documented", status)
		}
	}
	if post.Responses["200"].Headers["Set-Cookie"] == nil || post.Responses["429"].Headers["Retry-After"] == nil || post.Responses["409"].Headers["Retry-After"] == nil || post.Responses["400"].Headers != nil {
		t.Fatal("refresh response headers are not documented exactly")
	}
	config.Executor = nil
	if _, err := sessionhttp.NewRefreshOperation(config); err == nil {
		t.Fatal("refresh operation built without a rotation executor")
	}
}
