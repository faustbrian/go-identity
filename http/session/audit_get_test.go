package sessionhttp_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

type auditGetNative struct {
	input             sessionhttp.AuditGetInput
	calls, admissions int
	actor             identity.UserID
	err               error
	ignoreAdmission   bool
	bounded           func(context.Context) (context.Context, context.CancelFunc)
	change            func(*sessionhttp.AuditGetResult)
}

func (n *auditGetNative) AuditGetWithAdmission(ctx context.Context, input sessionhttp.AuditGetInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditGetResult, error) {
	n.calls++
	n.input = input
	bounded := ctx
	if n.bounded != nil {
		var cancel context.CancelFunc
		bounded, cancel = n.bounded(ctx)
		if cancel != nil {
			defer cancel()
		}
	}
	for range n.admissions {
		if err := admit(bounded, n.actor); err != nil && !n.ignoreAdmission {
			return sessionhttp.AuditGetResult{}, err
		}
	}
	out := sessionhttp.AuditGetResult{Record: sessionhttp.AuditGetRecord{
		RecordID: input.RecordID, TenantID: input.TenantID, EventType: "identity.session.create",
		OccurredAt: time.Date(2026, 12, 4, 12, 0, 0, 123000, time.UTC),
		Fields:     []sessionhttp.AuditGetField{{Name: "actor.id", Redacted: true}, {Name: "subject.id", Value: "permitted-subject"}},
	}}
	if n.change != nil {
		n.change(&out)
	}
	return out, n.err
}

type auditGetRate struct {
	configured bool
	calls      int
	facts      identityhttp.NetworkFacts
	actor      identity.UserID
	retry      time.Duration
	err        error
}

func (r *auditGetRate) Configured() bool { return r != nil && r.configured }
func (r *auditGetRate) AdmitAuditGet(ctx context.Context, facts identityhttp.NetworkFacts, actor identity.UserID) (time.Duration, error) {
	r.calls++
	r.facts, r.actor = facts, actor
	if _, ok := ctx.Deadline(); !ok {
		return 0, errors.New("private unbounded diagnostic")
	}
	return r.retry, r.err
}

func auditGetFixture(t testing.TB) (*auditGetNative, *auditGetRate, sessionhttp.AuditGetConfig) {
	t.Helper()
	n, rate := &auditGetNative{admissions: 1, actor: "authenticated-investigator"}, &auditGetRate{configured: true}
	return n, rate, sessionhttp.AuditGetConfig{
		Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 2048, MaximumDecodedBytes: 2048, MaximumFields: 32, MaximumDepth: 4}, MaximumForwardedHops: 1,
			TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}}},
		OriginalCookieName: "__Host-identity_session", Native: n, Rate: rate, MaximumDuration: time.Second,
	}
}

func auditGetRequest(query string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/v1/audit/get", nil)
	r.URL.RawQuery = query
	r.RequestURI = r.URL.RequestURI()
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.7:1234", &tls.ConnectionState{}
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))})
	return r
}

func serveAuditGet(t testing.TB, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("read changed cookie custody or omitted privacy headers")
	}
	if strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))) {
		t.Fatal("read disclosed credentials or diagnostics")
	}
	return w
}

func auditGetOperation(t testing.TB, c sessionhttp.AuditGetConfig) identityhttp.OperationDescriptor {
	t.Helper()
	op, err := sessionhttp.NewAuditGetOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func TestAuditGetCanonicalAdmissionAndSafeProjection(t *testing.T) {
	n, rate, c := auditGetFixture(t)
	op := auditGetOperation(t, c)
	w := serveAuditGet(t, op.Handler, auditGetRequest("recordID=CaseSensitive_~.-"))
	if w.Code != 200 || n.calls != 1 || rate.calls != 1 || n.input.TenantID != "tenant-a" || n.input.RecordID != "CaseSensitive_~.-" || n.input.Bearer.Token() == "" {
		t.Fatalf("exact original-cookie read failed: status=%d", w.Code)
	}
	if rate.actor != "authenticated-investigator" || !rate.facts.Valid() || rate.facts.TenantID() != "tenant-a" || rate.facts.ClientIP().String() != "198.51.100.7" {
		t.Fatal("quota did not receive the native authenticated actor and mapped network")
	}
	var result sessionhttp.AuditGetResult
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Record.TenantID != "tenant-a" || result.Record.RecordID != n.input.RecordID || len(result.Record.Fields) != 2 || !result.Record.Fields[0].Redacted || result.Record.Fields[0].Value != "" || result.Record.Fields[1].Value != "permitted-subject" {
		t.Fatal("permission-filtered record was not preserved")
	}
	if got := fmt.Sprintf("%+v", n.input); strings.Contains(got, n.input.Bearer.Token()) || strings.Contains(got, string(n.input.RecordID)) {
		t.Fatal("input formatting disclosed private custody")
	}
	if _, err := json.Marshal(n.input); err == nil {
		t.Fatal("input silently serialized original custody")
	}

	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	_, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	ops := doc.Operations()
	if len(ops) != 1 || ops[0].Record.OperationID != "identity.audit.get" || ops[0].Record.RatePolicy != "rate.admin" || ops[0].Record.CSRFOrigin.Mode != identityhttp.CSRFNone || ops[0].Record.Idempotency != "read" {
		t.Fatal("selected read lost its canonical policy")
	}
	parsed, err := openapi.ParseJSON(context.Background(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := parsed.Raw()
	for _, key := range []string{"paths", "/v1/audit/get", "get", "responses", "200", "content", "application/json", "schema"} {
		var ok bool
		node, ok = node.Lookup(key)
		if !ok {
			t.Fatal("missing closed public record schema")
		}
	}
	for name, payload := range map[string][]byte{
		"valid":            w.Body.Bytes(),
		"extra-payload":    bytes.Replace(w.Body.Bytes(), []byte(`"recordID":`), []byte(`"payload":{},"recordID":`), 1),
		"redacted-content": bytes.Replace(w.Body.Bytes(), []byte(`"value":"","redacted":true`), []byte(`"value":"hidden","redacted":true`), 1),
		"missing-tenant":   bytes.Replace(w.Body.Bytes(), []byte(`"tenantID":"tenant-a",`), nil, 1),
		"unknown-field":    bytes.Replace(w.Body.Bytes(), []byte(`"actor.id"`), []byte(`"payload"`), 1),
		"wrong-order":      bytes.Replace(w.Body.Bytes(), []byte(`"actor.id"`), []byte(`"subject.id"`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			instance, err := parse.JSON(context.Background(), bytes.NewReader(payload), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			report, err := validate.SchemaInstance(context.Background(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
			if err != nil || report.Valid() != (name == "valid") {
				t.Fatalf("closed schema validity=%v err=%v", report.Valid(), err)
			}
		})
	}
}

func TestAuditGetRejectsUntrustedEnvelopeBeforeOwners(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"body":                func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("x")); r.ContentLength = 1 },
		"http1-stream":        func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("")) },
		"unknown-length":      func(r *http.Request) { r.ContentLength = -1 },
		"transfer":            func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		"trailer":             func(r *http.Request) { r.Trailer = http.Header{"X-Actor": {"other"}} },
		"authorization":       func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"proxy-authorization": func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Bearer unused") },
		"key":                 func(r *http.Request) { r.Header["Idempotency-Key"] = []string{""} },
		"key-alias":           func(r *http.Request) { r.Header.Set("X_Idempotency_Key", "unused") },
		"csrf":                func(r *http.Request) { r.Header.Set("X-CSRF-Token", "unused") },
		"csrf-alias":          func(r *http.Request) { r.Header.Set("csrf_token", "unused") },
		"csrf-cookie":         func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "unused"}) },
		"key-cookie":          func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "Idempotency-Key", Value: "unused"}) },
		"cookie-case":         func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__Host-Identity_session", Value: "unused"}) },
		"cookie-duplicate":    func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) },
		"cookie-absent":       func(r *http.Request) { r.Header.Del("Cookie") },
		"impersonation-only":  func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_impersonation=unused") },
		"http":                func(r *http.Request) { r.TLS = nil },
		"unmapped":            func(r *http.Request) { r.Host = "other.example" },
		"method":              func(r *http.Request) { r.Method = http.MethodPost },
		"escaped-path":        func(r *http.Request) { r.URL.RawPath = "/v1/audit/%67et" },
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := auditGetFixture(t)
			r := auditGetRequest("recordID=exact")
			change(r)
			if w := serveAuditGet(t, auditGetOperation(t, c).Handler, r); w.Code < 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatalf("untrusted envelope reached native or quota: %d", w.Code)
			}
		})
	}
}

func TestAuditGetRejectsAmbiguousQuery(t *testing.T) {
	for _, query := range []string{"", "recordID", "recordID=", "recordID=a&recordID=b", "recordID=a&RecordID=b", "RecordID=a", "recordID=a&tenantID=other", "recordID=a&actorID=other", "recordID=a&csrf_token=x", "recordID=a&Idempotency-Key=x", "recordID=a&", "recordID=a;b", "recordID=%", "recordID=%ff", "recordID=%00", "recordID=a+b", "recordID=" + strings.Repeat("a", 129)} {
		t.Run(query, func(t *testing.T) {
			n, rate, c := auditGetFixture(t)
			w := serveAuditGet(t, auditGetOperation(t, c).Handler, auditGetRequest(query))
			if w.Code != 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatalf("query reached native or changed invalid-request classification: %d", w.Code)
			}
		})
	}
}

func TestAuditGetAdmissionAndNativeFailuresNeverDiscloseRecord(t *testing.T) {
	for _, tc := range []struct {
		name          string
		change        func(*auditGetNative, *auditGetRate)
		status, calls int
		retry         string
	}{
		{"no-admission", func(n *auditGetNative, _ *auditGetRate) { n.admissions = 0 }, 503, 0, ""},
		{"twice", func(n *auditGetNative, _ *auditGetRate) { n.admissions = 2; n.ignoreAdmission = true }, 503, 1, ""},
		{"no-actor", func(n *auditGetNative, _ *auditGetRate) { n.actor = "" }, 503, 0, ""},
		{"unbounded", func(n *auditGetNative, _ *auditGetRate) {
			n.bounded = func(context.Context) (context.Context, context.CancelFunc) { return context.Background(), nil }
		}, 503, 0, ""},
		{"longer-deadline", func(n *auditGetNative, _ *auditGetRate) {
			n.bounded = func(context.Context) (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), time.Minute)
			}
		}, 503, 0, ""},
		{"cancelled", func(n *auditGetNative, _ *auditGetRate) {
			n.bounded = func(ctx context.Context) (context.Context, context.CancelFunc) {
				child, cancel := context.WithCancel(ctx)
				cancel()
				return child, nil
			}
		}, 503, 0, ""},
		{"limited", func(_ *auditGetNative, r *auditGetRate) { r.retry, r.err = 3*time.Second, identityhttp.ErrRateLimited }, 429, 1, "3"},
		{"ignored-limited", func(n *auditGetNative, r *auditGetRate) {
			n.ignoreAdmission = true
			r.retry, r.err = time.Second, identityhttp.ErrRateLimited
		}, 429, 1, "1"},
		{"fractional-hint", func(_ *auditGetNative, r *auditGetRate) {
			r.retry, r.err = 1500*time.Millisecond, identityhttp.ErrRateLimited
		}, 503, 1, ""},
		{"oversized-hint", func(_ *auditGetNative, r *auditGetRate) { r.retry, r.err = 61*time.Second, identityhttp.ErrRateLimited }, 503, 1, ""},
		{"success-hint", func(_ *auditGetNative, r *auditGetRate) { r.retry = time.Second }, 503, 1, ""},
		{"rate-diagnostic", func(_ *auditGetNative, r *auditGetRate) { r.err = errors.New("private backend diagnostic") }, 503, 1, ""},
		{"denied-before-admission", func(n *auditGetNative, _ *auditGetRate) { n.admissions = 0; n.err = identity.ForbiddenError{} }, 403, 0, ""},
		{"partial-error", func(n *auditGetNative, _ *auditGetRate) { n.err = errors.New("private backend diagnostic") }, 503, 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, c := auditGetFixture(t)
			tc.change(n, rate)
			w := serveAuditGet(t, auditGetOperation(t, c).Handler, auditGetRequest("recordID=exact"))
			if w.Code != tc.status || rate.calls != tc.calls || w.Header().Get("Retry-After") != tc.retry || strings.Contains(w.Body.String(), "record") {
				t.Fatalf("failed admission disclosed record or retry: status=%d calls=%d", w.Code, rate.calls)
			}
		})
	}
}

func TestAuditGetAcceptsCompletedNativeChildContext(t *testing.T) {
	n, _, c := auditGetFixture(t)
	n.bounded = func(ctx context.Context) (context.Context, context.CancelFunc) {
		return context.WithTimeout(ctx, 500*time.Millisecond)
	}
	if w := serveAuditGet(t, auditGetOperation(t, c).Handler, auditGetRequest("recordID=exact")); w.Code != 200 {
		t.Fatalf("native return cancellation invalidated completed projection: %d", w.Code)
	}
}

func TestAuditGetPreservesAuthorizedDurableAuditIdentifier(t *testing.T) {
	n, _, c := auditGetFixture(t)
	want := "Service München " + strings.Repeat("x", 256)
	n.change = func(r *sessionhttp.AuditGetResult) { r.Record.Fields[1].Value = want }
	w := serveAuditGet(t, auditGetOperation(t, c).Handler, auditGetRequest("recordID=exact"))
	if w.Code != http.StatusOK {
		t.Fatalf("valid durable audit identifier rejected: %d", w.Code)
	}
	var result sessionhttp.AuditGetResult
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || len(result.Record.Fields) != 2 || result.Record.Fields[1].Value != want {
		t.Fatal("authorized audit identifier did not round-trip")
	}
}

func TestAuditGetRejectsUnsafeNativeProjection(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.AuditGetResult){
		"other-record":    func(r *sessionhttp.AuditGetResult) { r.Record.RecordID = "other" },
		"other-tenant":    func(r *sessionhttp.AuditGetResult) { r.Record.TenantID = "other" },
		"event-empty":     func(r *sessionhttp.AuditGetResult) { r.Record.EventType = "" },
		"event-injection": func(r *sessionhttp.AuditGetResult) { r.Record.EventType = "<raw>" },
		"zero-time":       func(r *sessionhttp.AuditGetResult) { r.Record.OccurredAt = time.Time{} },
		"offset-time": func(r *sessionhttp.AuditGetResult) {
			r.Record.OccurredAt = r.Record.OccurredAt.In(time.FixedZone("other", 3600))
		},
		"nil-fields": func(r *sessionhttp.AuditGetResult) { r.Record.Fields = nil },
		"extra-field": func(r *sessionhttp.AuditGetResult) {
			r.Record.Fields = append(r.Record.Fields, sessionhttp.AuditGetField{Name: "payload"})
		},
		"unknown-field":   func(r *sessionhttp.AuditGetResult) { r.Record.Fields[0].Name = "payload" },
		"duplicate-field": func(r *sessionhttp.AuditGetResult) { r.Record.Fields[1].Name = "actor.id" },
		"redacted-value":  func(r *sessionhttp.AuditGetResult) { r.Record.Fields[0].Value = "hidden" },
		"nul-value":       func(r *sessionhttp.AuditGetResult) { r.Record.Fields[1].Value = "bad\x00value" },
		"invalid-utf8":    func(r *sessionhttp.AuditGetResult) { r.Record.Fields[1].Value = "bad\xffvalue" },
		"oversized-value": func(r *sessionhttp.AuditGetResult) { r.Record.Fields[1].Value = strings.Repeat("x", 1025) },
	} {
		t.Run(name, func(t *testing.T) {
			n, _, c := auditGetFixture(t)
			n.change = change
			if w := serveAuditGet(t, auditGetOperation(t, c).Handler, auditGetRequest("recordID=exact")); w.Code != 503 || strings.Contains(w.Body.String(), "record") {
				t.Fatalf("unsafe native record escaped: %d", w.Code)
			}
		})
	}
}

func TestAuditGetInvalidConfigurationFailsClosed(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.AuditGetConfig){
		"nil-native":     func(c *sessionhttp.AuditGetConfig) { c.Native = (*auditGetNative)(nil) },
		"nil-rate":       func(c *sessionhttp.AuditGetConfig) { c.Rate = (*auditGetRate)(nil) },
		"unconfigured":   func(c *sessionhttp.AuditGetConfig) { c.Rate = &auditGetRate{} },
		"unbounded":      func(c *sessionhttp.AuditGetConfig) { c.MaximumDuration = 0 },
		"duration-large": func(c *sessionhttp.AuditGetConfig) { c.MaximumDuration = 31 * time.Second },
		"ordinary-name":  func(c *sessionhttp.AuditGetConfig) { c.OriginalCookieName = "session" },
		"impersonation":  func(c *sessionhttp.AuditGetConfig) { c.OriginalCookieName = "__Host-identity_impersonation" },
		"account-slot":   func(c *sessionhttp.AuditGetConfig) { c.OriginalCookieName = "__Host-identity-account-slot-1" },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, c := auditGetFixture(t)
			change(&c)
			if _, err := sessionhttp.NewAuditGetOperation(c); err == nil {
				t.Fatal("invalid custody or owner accepted")
			}
		})
	}
}

func FuzzAuditGetQuery(f *testing.F) {
	for _, query := range []string{"recordID=exact", "recordID=%2b%2f", "recordID=a&recordID=b", "RecordID=a", "recordID=%00", "recordID=%ff", "recordID=a&tenantID=other", "recordID=a&", "recordID=%"} {
		f.Add(query)
	}
	f.Fuzz(func(t *testing.T, query string) {
		if len(query) > 2048 {
			return
		}
		n, rate, c := auditGetFixture(t)
		w := serveAuditGet(t, auditGetOperation(t, c).Handler, auditGetRequest(query))
		if w.Code != 200 {
			if n.calls != 0 || rate.calls != 0 || w.Code != 400 {
				t.Fatalf("invalid query reached native or quota: %d", w.Code)
			}
			return
		}
		parsed, err := url.ParseQuery(query)
		if err != nil || len(parsed) != 1 || len(parsed["recordID"]) != 1 || string(n.input.RecordID) != parsed.Get("recordID") || !n.input.RecordID.Valid() || n.calls != 1 || rate.calls != 1 {
			t.Fatal("accepted query lost its exact opaque target or admission boundary")
		}
	})
}
