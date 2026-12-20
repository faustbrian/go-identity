package passwordhttp_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

// This double observes only the native consumer port. Real capability/browser
// authority and atomic replacement are exercised by the selected PG consumer.
type requiredChangeWork struct {
	calls   int
	request password.RequiredPasswordChangeRequest
}

func (s *requiredChangeWork) CompleteRequiredPasswordChange(ctx context.Context, r password.RequiredPasswordChangeRequest, key identity.IdempotencyKey) (password.ChangeResult, error) {
	s.calls++
	s.request = r
	if _, ok := ctx.Deadline(); !ok || key == (identity.IdempotencyKey{}) || r.Proof.ValidateBounds(32, 16384) != nil {
		panic("unbounded/unkeyed native request")
	}
	return password.ChangeResult{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", Outcome: identity.CommitOutcomeCommitted, CredentialVersion: 4, AuthorityInvalidated: true}, nil
}

func TestRequiredPasswordChangeHTTPPreservesOriginalCustodyAndDeniesAlternatives(t *testing.T) {
	for _, mode := range []string{"fresh", "origin", "missing-key", "duplicate-proof", "session-bearer", "body-target", "rate-outage", "wrong-route", "csrf-as-proof", "referer-fallback"} {
		t.Run(mode, func(t *testing.T) {
			f := newChange(t, session.CredentialBearer)
			owner := &requiredChangeWork{}
			now := f.clock.Now().UTC().Truncate(time.Second)
			signer, _ := capability.NewHMACSHA256Signer("test", []byte(strings.Repeat("x", 32)))
			wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, ID: "AwMDAwMDAwMDAwMDAwMDAw", Issuer: "https://issuer.test", Tenant: "tenant-a", Subject: "user-a", Audiences: []string{"identity-service"}, Resource: "identity.password/user-a", Operation: "identity.password.change", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			body := `{"newPassword":"synthetic-replacement-password"}`
			if mode == "body-target" {
				body = `{"newPassword":"synthetic-replacement-password","userID":"user-a"}`
			}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/password/change", strings.NewReader(body))
			r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.7:1234", &tls.ConnectionState{}
			r.Header.Set("Origin", "https://tenant.example")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Idempotency-Key", "original-required-change")
			r.Header.Set("X-Password-Change-Token", wire)
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: f.wire})
			switch mode {
			case "origin":
				r.Header.Set("Origin", "https://foreign.example")
			case "missing-key":
				r.Header.Del("Idempotency-Key")
			case "duplicate-proof":
				r.Header.Add("X-Password-Change-Token", wire)
			case "session-bearer":
				r.Header.Set("Authorization", "Bearer "+f.wire)
			case "rate-outage":
				f.rate.fail = true
			case "wrong-route":
				r.URL.Path = "/v1/password/reset-complete"
			case "csrf-as-proof":
				r.Header.Del("X-Password-Change-Token")
				r.Header.Set("X-CSRF-Token", f.wire)
			case "referer-fallback":
				r.Header.Del("Origin")
				r.Header.Set("Referer", "https://tenant.example/password/change")
			}
			feature, err := passwordhttp.NewRequiredPasswordChangeFeature(passwordhttp.RequiredPasswordChangeConfig{Network: f.config.Network, Service: owner, Rate: f.config.Rate, Origin: "https://tenant.example", ActorID: "public-entry", PolicyRevision: 1, MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Required password change", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			out := httptest.NewRecorder()
			h.ServeHTTP(out, r)
			if out.Header().Get("Set-Cookie") != "" || out.Header().Get("X-CSRF-Token") != "" || out.Header().Get("X-MFA-Token") != "" || out.Header().Get("X-Password-Change-Token") != "" || strings.Contains(out.Body.String(), wire) {
				t.Fatal("completion disclosed authority")
			}
			if mode == "fresh" {
				assertRequiredChangeWireResponse(t, doc.JSON(), "/v1/password/change", out.Body.Bytes())
				var result passwordhttp.RequiredPasswordChangeResponse
				if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &result) != nil || !result.Changed || result.CredentialVersion != 4 || owner.calls != 1 || owner.request.TenantID != "tenant-a" || owner.request.Cookie.Token() != f.wire || owner.request.Password.Len() != 0 {
					t.Fatal("original completion or cleanup lost", out.Code)
				}
			} else if out.Code == 200 || owner.calls != 0 {
				t.Fatal("alternate input reached native completion", mode, out.Code)
			}
		})
	}
}

func assertRequiredChangeWireResponse(t *testing.T, document []byte, route string, body []byte) {
	t.Helper()
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Raw()
	for _, field := range []string{"paths", route, "post", "responses", "200", "content", "application/json", "schema"} {
		var ok bool
		schema, ok = schema.Lookup(field)
		if !ok {
			t.Fatal("selected original response schema missing")
		}
	}
	instance, err := parse.JSON(t.Context(), bytes.NewReader(body), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	report, err := validate.SchemaInstance(t.Context(), parsed, schema, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
	if err != nil || !report.Valid() {
		t.Fatal("actual selected response violates original wire contract", err)
	}
}
