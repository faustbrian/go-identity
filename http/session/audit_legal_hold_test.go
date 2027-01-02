package sessionhttp_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

type legalHoldNative struct {
	calls      int
	admissions int
	input      sessionhttp.AuditLegalHoldInput
	err        error
	change     func(*sessionhttp.AuditLegalHoldResult)
	bounded    func(context.Context) context.Context
}

func (n *legalHoldNative) ChangeAuditLegalHoldWithAdmission(ctx context.Context, input sessionhttp.AuditLegalHoldInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditLegalHoldResult, error) {
	n.calls++
	n.input = input
	admitted := ctx
	if n.bounded != nil {
		admitted = n.bounded(ctx)
	}
	for range n.admissions {
		if err := admit(admitted, "authenticated-admin"); err != nil && n.admissions == 1 {
			return sessionhttp.AuditLegalHoldResult{}, err
		}
	}
	out := sessionhttp.AuditLegalHoldResult{HoldID: input.HoldID, HoldVersion: input.ExpectedVersion + 1, AuditID: auditPolicyID}
	if n.change != nil {
		n.change(&out)
	}
	return out, n.err
}

type legalHoldRate struct {
	calls  int
	ops    []string
	retry  time.Duration
	err    error
	during func()
}

func (*legalHoldRate) Configured() bool { return true }
func (r *legalHoldRate) AdmitAuditLegalHold(_ context.Context, _ identityhttp.NetworkFacts, op string, _ identity.UserID) (time.Duration, error) {
	r.calls++
	r.ops = append(r.ops, op)
	if r.during != nil {
		r.during()
	}
	return r.retry, r.err
}

func legalHoldHandler(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument, *legalHoldNative, *legalHoldRate) {
	t.Helper()
	_, _, policy := auditPolicyFixture(t)
	n, r := &legalHoldNative{admissions: 1}, &legalHoldRate{}
	ops, err := sessionhttp.NewAuditLegalHoldOperations(sessionhttp.AuditLegalHoldConfig{Network: policy.Network, TrustedOrigins: policy.TrustedOrigins, OriginalCookieName: policy.OriginalCookieName, Native: n, Rate: r, MaximumDuration: time.Second})
	if err != nil || len(ops) != 3 {
		t.Fatal(len(ops), err)
	}
	f, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: ops})
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal(err)
	}
	return h, doc, n, r
}

func legalHoldRequest(t testing.TB, path, body string, keyed bool) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.7:1234", &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("X-CSRF-Token", auditPolicyToken(2))
	if keyed {
		r.Header.Set("Idempotency-Key", auditPolicyKey)
	}
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: auditPolicyToken(3)})
	return r
}

const (
	legalHoldCreateBody  = `{"holdID":"hold-1","authority":"court_order","reason":"litigation","recordedFrom":"2026-01-01T00:00:00Z","recordedBefore":"2026-02-01T00:00:00.5Z","actions":["identity.user.update"],"expiresAt":"2030-01-01T00:00:00Z"}`
	legalHoldUpdateBody  = `{"holdID":"hold-1","expectedVersion":1,"authority":"court_order","reason":"litigation","recordIDs":["record-a","record-b"]}`
	legalHoldReleaseBody = `{"holdID":"hold-1","expectedVersion":2,"authority":"court_order","reason":"litigation"}`
)

func TestAuditLegalHoldRoutesPassExactInputAndCommittedProjection(t *testing.T) {
	h, doc, n, r := legalHoldHandler(t)
	for _, tc := range []struct {
		path, body string
		keyed      bool
		op         sessionhttp.AuditLegalHoldOperation
		version    uint64
	}{
		{"/v1/audit-retention/legal-hold/create", legalHoldCreateBody, true, sessionhttp.AuditLegalHoldCreate, 1},
		{"/v1/audit-retention/legal-hold/update", legalHoldUpdateBody, true, sessionhttp.AuditLegalHoldUpdate, 2},
		{"/v1/audit-retention/legal-hold/release", legalHoldReleaseBody, false, sessionhttp.AuditLegalHoldRelease, 3},
	} {
		w := serveAuditPolicy(t, h, legalHoldRequest(t, tc.path, tc.body, tc.keyed))
		var got sessionhttp.AuditLegalHoldResult
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.HoldID != "hold-1" || got.HoldVersion != tc.version || got.AuditID != auditPolicyID {
			t.Fatalf("%s: status=%d body=%s", tc.path, w.Code, w.Body.String())
		}
		in := n.input
		if in.Operation != tc.op || in.TenantID != "tenant-a" || in.Bearer.Token() != auditPolicyToken(3) || in.Authority != "court_order" || in.Reason != "litigation" {
			t.Fatalf("%s: custody or codes changed", tc.path)
		}
		if (in.Key == (identity.IdempotencyKey{})) == tc.keyed {
			t.Fatalf("%s: idempotency custody wrong", tc.path)
		}
	}
	if n.calls != 3 || r.calls != 3 {
		t.Fatalf("native=%d rate=%d", n.calls, r.calls)
	}
	if want := []string{"identity.audit-retention.legal-hold.create", "identity.audit-retention.legal-hold.update", "identity.audit-retention.legal-hold.release"}; strings.Join(r.ops, " ") != strings.Join(want, " ") {
		t.Fatalf("admitted operations = %v", r.ops)
	}
	n.calls = 0
	serveAuditPolicy(t, h, legalHoldRequest(t, "/v1/audit-retention/legal-hold/create", legalHoldCreateBody, true))
	if n.input.RecordedBefore.Format(time.RFC3339Nano) != "2026-02-01T00:00:00.5Z" || len(n.input.Actions) != 1 || n.input.ExpiresAt.Year() != 2030 {
		t.Fatal("window, actions or expiry changed")
	}
	if len(doc.Operations()) != 3 || !strings.Contains(string(doc.JSON()), "/v1/audit-retention/legal-hold/release") {
		t.Fatal("OpenAPI document lacks the three hold operations")
	}
}

func TestAuditLegalHoldRoutesDenyWrongCustodyAndFields(t *testing.T) {
	h, _, n, _ := legalHoldHandler(t)
	for name, r := range map[string]*http.Request{
		"release with key":       legalHoldRequest(t, "/v1/audit-retention/legal-hold/release", legalHoldReleaseBody, true),
		"create without key":     legalHoldRequest(t, "/v1/audit-retention/legal-hold/create", legalHoldCreateBody, false),
		"create with version":    legalHoldRequest(t, "/v1/audit-retention/legal-hold/create", strings.Replace(legalHoldCreateBody, `"holdID"`, `"expectedVersion":1,"holdID"`, 1), true),
		"update without version": legalHoldRequest(t, "/v1/audit-retention/legal-hold/update", strings.Replace(legalHoldUpdateBody, `"expectedVersion":1,`, "", 1), true),
		"release with scope":     legalHoldRequest(t, "/v1/audit-retention/legal-hold/release", strings.Replace(legalHoldReleaseBody, `"holdID"`, `"recordIDs":["a"],"holdID"`, 1), false),
		"unknown field":          legalHoldRequest(t, "/v1/audit-retention/legal-hold/update", strings.Replace(legalHoldUpdateBody, `"holdID"`, `"tenantID":"other","holdID"`, 1), true),
		"invalid hold ID":        legalHoldRequest(t, "/v1/audit-retention/legal-hold/release", strings.Replace(legalHoldReleaseBody, "hold-1", "-hold", 1), false),
		"float version":          legalHoldRequest(t, "/v1/audit-retention/legal-hold/release", strings.Replace(legalHoldReleaseBody, `"expectedVersion":2`, `"expectedVersion":2.0`, 1), false),
		"nanosecond instant":     legalHoldRequest(t, "/v1/audit-retention/legal-hold/create", strings.Replace(legalHoldCreateBody, "00.5Z", "00.5000001Z", 1), true),
		"empty record list":      legalHoldRequest(t, "/v1/audit-retention/legal-hold/update", strings.Replace(legalHoldUpdateBody, `["record-a","record-b"]`, `[]`, 1), true),
	} {
		w := serveAuditPolicy(t, h, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status=%d body=%s", name, w.Code, w.Body.String())
		}
	}
	if n.calls != 0 {
		t.Fatal("rejected requests reached native work")
	}
	n.err = identity.ConflictError{}
	if w := serveAuditPolicy(t, h, legalHoldRequest(t, "/v1/audit-retention/legal-hold/release", legalHoldReleaseBody, false)); w.Code != http.StatusConflict {
		t.Fatalf("native conflict status=%d", w.Code)
	}
}

func TestAuditLegalHoldRoutesDenyForeignCustody(t *testing.T) {
	const path = "/v1/audit-retention/legal-hold/update"
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		status int
	}{
		{"authorization header", func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }, 400},
		{"query", func(r *http.Request) { r.URL.RawQuery = "tenant=other" }, 400},
		{"trailer", func(r *http.Request) { r.Trailer = http.Header{"X-Late": {"1"}} }, 400},
		{"referer only", func(r *http.Request) { r.Header.Del("Origin"); r.Header.Set("Referer", "https://tenant.example/") }, 403},
		{"missing csrf", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"alternate csrf spelling", func(r *http.Request) {
			token := r.Header.Get("X-CSRF-Token")
			r.Header.Del("X-CSRF-Token")
			r.Header["X_Csrf_Token"] = []string{token}
		}, 400},
		{"alternate cookie spelling", func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__host-identity_session", Value: auditPolicyToken(4)})
		}, 400},
		{"csrf cookie", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "csrf_token", Value: auditPolicyToken(2)}) }, 400},
		{"non-tenant host", func(r *http.Request) { r.Host = "other.example"; r.Header.Set("Origin", "https://other.example") }, 421},
		{"plain http", func(r *http.Request) { r.TLS = nil }, 421},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, n, _ := legalHoldHandler(t)
			r := legalHoldRequest(t, path, legalHoldUpdateBody, true)
			tc.mutate(r)
			w := serveAuditPolicy(t, h, r)
			if w.Code != tc.status || n.calls != 0 {
				t.Fatalf("status=%d want %d native=%d body=%s", w.Code, tc.status, n.calls, w.Body.String())
			}
		})
	}
}

func TestAuditLegalHoldRoutesBoundAdmissionAndResult(t *testing.T) {
	const path = "/v1/audit-retention/legal-hold/release"
	t.Run("rate limited", func(t *testing.T) {
		h, _, _, r := legalHoldHandler(t)
		r.retry, r.err = 7*time.Second, identityhttp.ErrRateLimited
		w := serveAuditPolicy(t, h, legalHoldRequest(t, path, legalHoldReleaseBody, false))
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "7" {
			t.Fatalf("status=%d retry=%q", w.Code, w.Header().Get("Retry-After"))
		}
	})
	for _, tc := range []struct {
		name   string
		native func(*legalHoldNative)
	}{
		{"native skips admission", func(n *legalHoldNative) { n.admissions = 0 }},
		{"admission called twice", func(n *legalHoldNative) { n.admissions = 2 }},
		{"wrong hold ID", func(n *legalHoldNative) { n.change = func(r *sessionhttp.AuditLegalHoldResult) { r.HoldID = "hold-2" } }},
		{"wrong hold version", func(n *legalHoldNative) { n.change = func(r *sessionhttp.AuditLegalHoldResult) { r.HoldVersion++ } }},
		{"noncanonical audit ID", func(n *legalHoldNative) {
			n.change = func(r *sessionhttp.AuditLegalHoldResult) { r.AuditID = "AAAAAAAAAAAAAAAAAAAAAA" }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, n, _ := legalHoldHandler(t)
			tc.native(n)
			w := serveAuditPolicy(t, h, legalHoldRequest(t, path, legalHoldReleaseBody, false))
			if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "holdVersion") {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

// Construction refuses incomplete configuration and every reserved or
// non-host session cookie name; each hold route serves only its exact path
// and POST, and a rate store failure or a fractional rate hint is
// unavailable rather than a partial admission.
func TestAuditLegalHoldConstructionRoutesAndRateFailures(t *testing.T) {
	_, _, policy := auditPolicyFixture(t)
	valid := sessionhttp.AuditLegalHoldConfig{Network: policy.Network, TrustedOrigins: policy.TrustedOrigins, OriginalCookieName: policy.OriginalCookieName,
		Native: &legalHoldNative{admissions: 1}, Rate: &legalHoldRate{}, MaximumDuration: time.Second}
	for name, mutate := range map[string]func(*sessionhttp.AuditLegalHoldConfig){
		"no native":            func(c *sessionhttp.AuditLegalHoldConfig) { c.Native = nil },
		"no rate":              func(c *sessionhttp.AuditLegalHoldConfig) { c.Rate = nil },
		"sub-millisecond":      func(c *sessionhttp.AuditLegalHoldConfig) { c.MaximumDuration = time.Microsecond },
		"over 30s":             func(c *sessionhttp.AuditLegalHoldConfig) { c.MaximumDuration = time.Minute },
		"non-host cookie":      func(c *sessionhttp.AuditLegalHoldConfig) { c.OriginalCookieName = "identity_session" },
		"bare host prefix":     func(c *sessionhttp.AuditLegalHoldConfig) { c.OriginalCookieName = "__Host-" },
		"account-set cookie":   func(c *sessionhttp.AuditLegalHoldConfig) { c.OriginalCookieName = "__Host-identity-account-slot-1" },
		"impersonation cookie": func(c *sessionhttp.AuditLegalHoldConfig) { c.OriginalCookieName = "__Host-identity_impersonation" },
		"invalid cookie name":  func(c *sessionhttp.AuditLegalHoldConfig) { c.OriginalCookieName = "__Host-bad name" },
		"zero network":         func(c *sessionhttp.AuditLegalHoldConfig) { c.Network = identityhttp.NetworkConfig{} },
		"no trusted origin":    func(c *sessionhttp.AuditLegalHoldConfig) { c.TrustedOrigins = nil },
	} {
		c := valid
		mutate(&c)
		if ops, err := sessionhttp.NewAuditLegalHoldOperations(c); err == nil || len(ops) != 0 {
			t.Errorf("%s: construction accepted", name)
		}
	}
	ops, err := sessionhttp.NewAuditLegalHoldOperations(valid)
	if err != nil || len(ops) != 3 {
		t.Fatal(err)
	}
	release := ops[2].Handler
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		status int
		allow  string
	}{
		{"other path", func(r *http.Request) { r.URL.Path = "/v1/audit-retention/legal-hold/releases" }, 404, ""},
		{"other method", func(r *http.Request) { r.Method = http.MethodPut }, 405, "POST"},
	} {
		r := legalHoldRequest(t, "/v1/audit-retention/legal-hold/release", legalHoldReleaseBody, false)
		tc.mutate(r)
		w := serveAuditPolicy(t, release, r)
		if w.Code != tc.status || w.Header().Get("Allow") != tc.allow {
			t.Errorf("%s: status=%d allow=%q", tc.name, w.Code, w.Header().Get("Allow"))
		}
	}
	for name, setup := range map[string]func(*legalHoldRate){
		"rate store failure":  func(r *legalHoldRate) { r.err = context.DeadlineExceeded },
		"fractional hint":     func(r *legalHoldRate) { r.retry, r.err = 1500*time.Millisecond, identityhttp.ErrRateLimited },
		"over a minute hint":  func(r *legalHoldRate) { r.retry, r.err = 2*time.Minute, identityhttp.ErrRateLimited },
		"allowed with a hint": func(r *legalHoldRate) { r.retry = time.Second },
	} {
		h, _, n, r := legalHoldHandler(t)
		setup(r)
		w := serveAuditPolicy(t, h, legalHoldRequest(t, "/v1/audit-retention/legal-hold/release", legalHoldReleaseBody, false))
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "" || n.calls != 1 || strings.Contains(w.Body.String(), "holdVersion") {
			t.Errorf("%s: status=%d retry=%q body=%s", name, w.Code, w.Header().Get("Retry-After"), w.Body.String())
		}
	}
	h, _, n, _ := legalHoldHandler(t)
	n.admissions, n.err = 0, identity.ForbiddenError{}
	if w := serveAuditPolicy(t, h, legalHoldRequest(t, "/v1/audit-retention/legal-hold/release", legalHoldReleaseBody, false)); w.Code != http.StatusForbidden {
		t.Fatalf("a refusal before admission lost its category: %d", w.Code)
	}
}
