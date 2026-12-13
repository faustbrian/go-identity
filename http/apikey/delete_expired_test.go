package apikeyhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

// These ports prove HTTP mapping and projection only. Native/Reference consumers
// separately prove authentication, stored CSRF, policy and committed persistence.
type deleteExpiredPort struct {
	input             DeleteExpiredInput
	result            apikey.DeleteExpiredResult
	err               error
	calls, admissions int
	ignoreAdmission   bool
	admissionContext  func(context.Context) context.Context
}

func (p *deleteExpiredPort) DeleteExpiredWithAdmission(ctx context.Context, in DeleteExpiredInput, admit func(context.Context, identity.UserID) error) (apikey.DeleteExpiredResult, error) {
	p.calls++
	p.input = in
	if p.admissionContext != nil {
		ctx = p.admissionContext(ctx)
	}
	for range p.admissions {
		if err := admit(ctx, "actual-admin"); err != nil && !p.ignoreAdmission {
			return apikey.DeleteExpiredResult{}, err
		}
	}
	return p.result, p.err
}

type deleteExpiredRatePort struct {
	configured bool
	calls      int
	facts      identityhttp.NetworkFacts
	actor      identity.UserID
	retry      time.Duration
	err        error
}

func (p *deleteExpiredRatePort) Configured() bool { return p != nil && p.configured }
func (p *deleteExpiredRatePort) AdmitAPIKeyDeleteExpired(_ context.Context, f identityhttp.NetworkFacts, u identity.UserID) (time.Duration, error) {
	p.calls++
	p.facts, p.actor = f, u
	return p.retry, p.err
}

func deleteExpiredToken(b byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}
func deleteExpiredFixture(t testing.TB) (*deleteExpiredPort, *deleteExpiredRatePort, DeleteExpiredConfig) {
	t.Helper()
	op := identity.FeatureOperation{Owner: "identity/apikey", OperationID: deleteExpiredOperation, SchemaID: "apikey-delete-expired-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	id := identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	p := &deleteExpiredPort{admissions: 1, result: apikey.DeleteExpiredResult{Deleted: 2, NextCursor: "opaque_position", Receipt: identity.CommandResult{
		Binding: identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "actual-admin", ActorID: "actual-admin", ActorKind: authorization.SubjectUser, OperationID: deleteExpiredOperation, RecordID: string(id), SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "admin-policy", PolicyVersion: 1, CorrelationID: "original-correlation"},
		Outcome: identity.CommitOutcomeCommitted, AuditEventID: "batch-audit", Feature: &identity.FeatureReceipt{Operation: op, AfterVersion: 1},
	}}}
	if err := p.result.Receipt.Validate(); err != nil {
		t.Fatal("invalid fixture receipt", err)
	}
	rate := &deleteExpiredRatePort{configured: true}
	c := DeleteExpiredConfig{Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 4096, MaximumDecodedBytes: 4096, MaximumFields: 32, MaximumDepth: 4}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}}}, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"}, OriginalCookieName: "__Host-identity_session", Native: p, Rate: rate, MaximumDuration: time.Second}
	return p, rate, c
}
func deleteExpiredHTTP(t testing.TB, c DeleteExpiredConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	f, err := NewDeleteExpiredFeature(c)
	if err != nil {
		t.Fatal("construct selected delete-expired feature", err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Expiry cleanup", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal("construct documented delete-expired handler", err)
	}
	return h, doc
}
func deleteExpiredRequest(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, deleteExpiredPath, strings.NewReader(body))
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.7:1234", &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("X-CSRF-Token", deleteExpiredToken(2))
	r.Header.Set("Idempotency-Key", "original-expiry-key")
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: deleteExpiredToken(3)})
	return r
}
func deleteExpiredServe(t testing.TB, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("response lost privacy headers or changed cookie custody")
	}
	for _, private := range []string{deleteExpiredToken(2), deleteExpiredToken(3), "original-expiry-key", "private backend diagnostic", "actual-admin"} {
		if strings.Contains(w.Body.String()+w.Header().Get("Location"), private) {
			t.Fatal("response disclosed private custody")
		}
	}
	return w
}

func TestDeleteExpiredHTTPMapsOriginalCookieAndKeyedPage(t *testing.T) {
	p, rate, c := deleteExpiredFixture(t)
	h, doc := deleteExpiredHTTP(t, c)
	for range 2 {
		w := deleteExpiredServe(t, h, deleteExpiredRequest(`{"limit":3,"cursor":"previous_position","correlationID":"trace-1"}`))
		if w.Code != 200 || w.Body.String() != "{\"deleted\":2,\"nextCursor\":\"opaque_position\"}\n" {
			t.Fatalf("page status=%d body=%s", w.Code, w.Body.String())
		}
	}
	if p.calls != 2 || rate.calls != 2 || rate.actor != "actual-admin" || !rate.facts.Valid() || rate.facts.TenantID() != "tenant-a" || rate.facts.ClientIP().String() != "198.51.100.7" {
		t.Fatal("retry omitted fresh native/shared administrator admission")
	}
	in := p.input
	csrf, _ := in.CSRF.Reveal()
	if in.TenantID != "tenant-a" || in.Credential.Kind() != session.CredentialCookie || csrf != deleteExpiredToken(2) || in.Limit != 3 || in.Cursor != "previous_position" || in.CorrelationID != "trace-1" {
		t.Fatal("lost exact original cookie/page input")
	}
	token, _ := session.ParseToken(deleteExpiredToken(3))
	digestKey, _ := session.NewDigestKey(1, bytes.Repeat([]byte{83}, 32))
	want, _ := token.Digest(digestKey, "tenant-a")
	got, err := in.Credential.Digest(digestKey, "tenant-a")
	if err != nil || got != want {
		t.Fatal("cookie credential was substituted")
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-expiry-key"))
	wantKey, _ := key.Digest([32]byte{1})
	gotKey, err := in.IdempotencyKey.Digest([32]byte{1})
	if err != nil || gotKey != wantKey {
		t.Fatal("original idempotency key was changed")
	}
	ops := doc.Operations()
	if len(ops) != 1 || ops[0].Record.OperationID != deleteExpiredOperation || ops[0].Record.RatePolicy != "rate.admin" || ops[0].Record.Idempotency != "keyed" || ops[0].Record.CSRFOrigin.Mode != identityhttp.CSRFSessionState || ops[0].Record.CSRFOrigin.TokenMaximumAge != 0 {
		t.Fatal("wrong selected canonical cookie/admin operation")
	}
	if _, err := json.Marshal(in); err == nil || !strings.Contains(fmt.Sprint(in), "redacted") {
		t.Fatal("borrowed input is serializable or unredacted")
	}
}

func TestDeleteExpiredHTTPInvalidConfigurationDoesNotAccessOwners(t *testing.T) {
	for name, change := range map[string]func(*DeleteExpiredConfig){
		"native":        func(c *DeleteExpiredConfig) { c.Native = nil },
		"typed-native":  func(c *DeleteExpiredConfig) { c.Native = (*deleteExpiredPort)(nil) },
		"rate":          func(c *DeleteExpiredConfig) { c.Rate = nil },
		"unconfigured":  func(c *DeleteExpiredConfig) { c.Rate = &deleteExpiredRatePort{} },
		"origin":        func(c *DeleteExpiredConfig) { c.TrustedOrigins = nil },
		"cookie":        func(c *DeleteExpiredConfig) { c.OriginalCookieName = "session" },
		"child-cookie":  func(c *DeleteExpiredConfig) { c.OriginalCookieName = "__Host-identity_impersonation" },
		"duration":      func(c *DeleteExpiredConfig) { c.MaximumDuration = 0 },
		"long-duration": func(c *DeleteExpiredConfig) { c.MaximumDuration = 31 * time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			p, rate, c := deleteExpiredFixture(t)
			change(&c)
			if _, err := NewDeleteExpiredFeature(c); err == nil || p.calls != 0 || rate.calls != 0 {
				t.Fatal("invalid construction accessed owners or selected a route")
			}
		})
	}
}

func TestDeleteExpiredHTTPAcceptsNativeEmptyPageHints(t *testing.T) {
	for _, body := range []string{`{"limit":3,"cursor":""}`, `{"limit":3,"correlationID":""}`, `{"limit":3,"cursor":"","correlationID":""}`} {
		p, _, c := deleteExpiredFixture(t)
		h, doc := deleteExpiredHTTP(t, c)
		w := deleteExpiredServe(t, h, deleteExpiredRequest(body))
		if w.Code != 200 || p.input.Cursor != "" || p.input.CorrelationID != "" || p.input.Limit != 3 {
			t.Fatal("valid native empty page hint was rejected or replaced", w.Code)
		}
		parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		node := parsed.Raw()
		for _, part := range []string{"paths", deleteExpiredPath, "post", "requestBody", "content", "application/json", "schema"} {
			var ok bool
			node, ok = node.Lookup(part)
			if !ok {
				t.Fatal("request schema missing", part)
			}
		}
		instance, err := parse.JSON(t.Context(), strings.NewReader(body), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionRequest})
		if err != nil || !report.Valid() {
			t.Fatal("valid native empty page hint violates OpenAPI", err)
		}
	}
}

func TestDeleteExpiredHTTPDeniesInvalidEnvelopeBeforeOwners(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"origin":         func(r *http.Request) { r.Header.Del("Origin"); r.Header.Set("Referer", "https://tenant.example/") },
		"csrf":           func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"duplicate-csrf": func(r *http.Request) { r.Header.Add("X-CSRF-Token", deleteExpiredToken(2)) },
		"cookie":         func(r *http.Request) { r.Header.Del("Cookie") },
		"child-cookie":   func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_impersonation="+deleteExpiredToken(3)) },
		"bearer":         func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"key":            func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"duplicate-key":  func(r *http.Request) { r.Header.Add("Idempotency-Key", "original-expiry-key") },
		"query":          func(r *http.Request) { r.URL.RawQuery = "limit=3" },
		"trailer":        func(r *http.Request) { r.Trailer = http.Header{"X-CSRF-Token": []string{deleteExpiredToken(2)}} },
		"http":           func(r *http.Request) { r.TLS = nil },
		"tenant":         func(r *http.Request) { r.Host = "unknown.example" },
	} {
		t.Run(name, func(t *testing.T) {
			p, rate, c := deleteExpiredFixture(t)
			h, _ := deleteExpiredHTTP(t, c)
			r := deleteExpiredRequest(`{"limit":3}`)
			change(r)
			w := deleteExpiredServe(t, h, r)
			if w.Code < 400 || p.calls != 0 || rate.calls != 0 || strings.Contains(w.Body.String(), "deleted") {
				t.Fatal("invalid envelope reached native admission", w.Code)
			}
		})
	}
}

func TestDeleteExpiredHTTPRequiresClosedBoundedPage(t *testing.T) {
	for _, body := range []string{`{}`, `{"limit":0}`, `{"limit":501}`, `{"limit":1e0}`, `{"limit":null}`, `{"Limit":3}`, `{"limit":3,"limit":4}`, `{"limit":3,"cursor":null}`, `{"limit":3,"cursor":"` + strings.Repeat("a", 513) + `"}`, `{"limit":3,"correlationID":null}`, `{"limit":3,"ownerID":"other"}`, `{"limit":3,"tenantID":"other"}`, `{"limit":3,"actorID":"other"}`, `{"limit":3,"network":"127.0.0.1"}`, `{"limit":3,"IdempotencyKey":"other"}`} {
		p, rate, c := deleteExpiredFixture(t)
		h, _ := deleteExpiredHTTP(t, c)
		w := deleteExpiredServe(t, h, deleteExpiredRequest(body))
		if w.Code != 400 || p.calls != 0 || rate.calls != 0 {
			t.Fatal("invalid page reached owner", w.Code)
		}
	}
}

func TestDeleteExpiredHTTPNativeErrorsWithholdPlausiblePage(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
	}{
		{apikey.ErrInvalid, 400}, {apikey.ErrDenied, 403}, {session.ErrUnauthenticated, 403}, {session.ErrCSRFDenied, 403}, {identity.ConflictError{}, 409}, {identity.UnknownCommitError{}, 503}, {context.DeadlineExceeded, 503}, {errors.New("private backend diagnostic"), 503},
	} {
		p, _, c := deleteExpiredFixture(t)
		p.err = tc.err
		h, _ := deleteExpiredHTTP(t, c)
		w := deleteExpiredServe(t, h, deleteExpiredRequest(`{"limit":3}`))
		if w.Code != tc.status || strings.Contains(w.Body.String(), "deleted") || strings.Contains(w.Body.String(), "nextCursor") {
			t.Fatal("native failure disclosed a page", w.Code)
		}
	}
}

func TestDeleteExpiredHTTPRequiresOneSuccessfulBoundedAdmission(t *testing.T) {
	for _, tc := range []struct {
		name       string
		admissions int
		retry      time.Duration
		err        error
		status     int
	}{
		{"missing", 0, 0, nil, 503}, {"duplicate", 2, 0, nil, 503}, {"limited", 1, 2 * time.Second, identityhttp.ErrRateLimited, 429}, {"bad-retry", 1, time.Millisecond, identityhttp.ErrRateLimited, 503}, {"backend", 1, 0, identityhttp.ErrRateUnavailable, 503}, {"success-with-retry", 1, time.Second, nil, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, rate, c := deleteExpiredFixture(t)
			p.admissions, p.ignoreAdmission = tc.admissions, true
			rate.retry, rate.err = tc.retry, tc.err
			h, _ := deleteExpiredHTTP(t, c)
			w := deleteExpiredServe(t, h, deleteExpiredRequest(`{"limit":3}`))
			if w.Code != tc.status || strings.Contains(w.Body.String(), "deleted") || rate.calls > 1 {
				t.Fatal("invalid admission succeeded", w.Code)
			}
			if (w.Header().Get("Retry-After") != "") != (tc.status == 429) {
				t.Fatal("retry hint was missing or fabricated")
			}
		})
	}
	for name, bounded := range map[string]func(context.Context) context.Context{
		"unbounded": func(context.Context) context.Context { return context.Background() },
		"extended": func(context.Context) context.Context {
			ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
			t.Cleanup(cancel)
			return ctx
		},
		"canceled": func(ctx context.Context) context.Context {
			ctx, cancel := context.WithCancel(ctx)
			cancel()
			return ctx
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, rate, c := deleteExpiredFixture(t)
			p.admissionContext, p.ignoreAdmission = bounded, true
			h, _ := deleteExpiredHTTP(t, c)
			w := deleteExpiredServe(t, h, deleteExpiredRequest(`{"limit":3}`))
			if w.Code != 503 || rate.calls != 0 {
				t.Fatal("invalid context reached quota", w.Code)
			}
		})
	}
}

func TestDeleteExpiredHTTPRejectsUnconfirmedOrMismatchedResults(t *testing.T) {
	for name, change := range map[string]func(*apikey.DeleteExpiredResult){
		"unknown": func(o *apikey.DeleteExpiredResult) {
			o.Receipt.Outcome = identity.CommitOutcomeUnknown
			o.Receipt.AuditEventID = ""
			o.Receipt.Feature.AfterVersion = 0
		},
		"tenant": func(o *apikey.DeleteExpiredResult) { o.Receipt.Binding.TenantID = "other" },
		"actor":  func(o *apikey.DeleteExpiredResult) { o.Receipt.Binding.ActorID = "other" },
		"record": func(o *apikey.DeleteExpiredResult) { o.Receipt.Binding.RecordID = "other" },
		"schema": func(o *apikey.DeleteExpiredResult) { o.Receipt.Binding.SchemaID = "other" },
		"version": func(o *apikey.DeleteExpiredResult) {
			o.Receipt.Feature.BeforeVersion = 1
			o.Receipt.Feature.AfterVersion = 2
		},
		"count":  func(o *apikey.DeleteExpiredResult) { o.Deleted = 4 },
		"cursor": func(o *apikey.DeleteExpiredResult) { o.NextCursor = strings.Repeat("a", 513) },
	} {
		t.Run(name, func(t *testing.T) {
			p, _, c := deleteExpiredFixture(t)
			change(&p.result)
			h, _ := deleteExpiredHTTP(t, c)
			w := deleteExpiredServe(t, h, deleteExpiredRequest(`{"limit":3}`))
			if w.Code != 503 || strings.Contains(w.Body.String(), "deleted") || strings.Contains(w.Body.String(), "nextCursor") {
				t.Fatal("unconfirmed page was disclosed", w.Code)
			}
		})
	}
}

func TestDeleteExpiredHTTPResponsesMatchSelectedOpenAPI(t *testing.T) {
	for _, variant := range []string{"page", "zero", "denied", "unknown", "collision", "limited"} {
		t.Run(variant, func(t *testing.T) {
			p, rate, c := deleteExpiredFixture(t)
			want := 200
			switch variant {
			case "zero":
				p.result.Deleted, p.result.NextCursor = 0, ""
			case "denied":
				p.err = apikey.ErrDenied
				want = 403
			case "unknown":
				p.err = identity.UnknownCommitError{}
				want = 503
			case "collision":
				p.err = identity.ConflictError{}
				want = 409
			case "limited":
				rate.err, rate.retry = identityhttp.ErrRateLimited, 2*time.Second
				want = 429
			}
			h, doc := deleteExpiredHTTP(t, c)
			w := deleteExpiredServe(t, h, deleteExpiredRequest(`{"limit":3}`))
			if w.Code != want {
				t.Fatal("unexpected response status", w.Code)
			}
			if variant == "zero" && w.Body.String() != "{\"deleted\":0}\n" {
				t.Fatal("zero committed page was lost or cursor was fabricated")
			}
			parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			node := parsed.Raw()
			for _, part := range []string{"paths", deleteExpiredPath, "post", "responses", strconv.Itoa(w.Code), "content", "application/json", "schema"} {
				var ok bool
				node, ok = node.Lookup(part)
				if !ok {
					t.Fatal("response schema missing", part)
				}
			}
			instance, err := parse.JSON(t.Context(), bytes.NewReader(w.Body.Bytes()), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
			if err != nil || !report.Valid() {
				t.Fatal("actual response violates selected OpenAPI", err)
			}
			var document struct {
				Paths map[string]json.RawMessage `json:"paths"`
			}
			if json.Unmarshal(doc.JSON(), &document) != nil || len(document.Paths) != 1 || document.Paths[deleteExpiredPath] == nil {
				t.Fatal("advertised unselected route")
			}
		})
	}
}
