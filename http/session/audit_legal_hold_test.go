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
	calls int
	input sessionhttp.AuditLegalHoldInput
	err   error
}

func (n *legalHoldNative) ChangeAuditLegalHoldWithAdmission(ctx context.Context, input sessionhttp.AuditLegalHoldInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditLegalHoldResult, error) {
	n.calls++
	n.input = input
	if err := admit(ctx, "authenticated-admin"); err != nil {
		return sessionhttp.AuditLegalHoldResult{}, err
	}
	return sessionhttp.AuditLegalHoldResult{HoldID: input.HoldID, HoldVersion: input.ExpectedVersion + 1, AuditID: auditPolicyID}, n.err
}

type legalHoldRate struct{ calls int }

func (*legalHoldRate) Configured() bool { return true }
func (r *legalHoldRate) AdmitAuditLegalHold(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error) {
	r.calls++
	return 0, nil
}

func legalHoldHandler(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument, *legalHoldNative, *legalHoldRate) {
	t.Helper()
	_, _, policy := auditPolicyFixture(t)
	n, r := &legalHoldNative{}, &legalHoldRate{}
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

func legalHoldRequest(path, body string, keyed bool) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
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
		w := serveAuditPolicy(t, h, legalHoldRequest(tc.path, tc.body, tc.keyed))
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
	n.calls = 0
	serveAuditPolicy(t, h, legalHoldRequest("/v1/audit-retention/legal-hold/create", legalHoldCreateBody, true))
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
		"release with key":       legalHoldRequest("/v1/audit-retention/legal-hold/release", legalHoldReleaseBody, true),
		"create without key":     legalHoldRequest("/v1/audit-retention/legal-hold/create", legalHoldCreateBody, false),
		"create with version":    legalHoldRequest("/v1/audit-retention/legal-hold/create", strings.Replace(legalHoldCreateBody, `"holdID"`, `"expectedVersion":1,"holdID"`, 1), true),
		"update without version": legalHoldRequest("/v1/audit-retention/legal-hold/update", strings.Replace(legalHoldUpdateBody, `"expectedVersion":1,`, "", 1), true),
		"release with scope":     legalHoldRequest("/v1/audit-retention/legal-hold/release", strings.Replace(legalHoldReleaseBody, `"holdID"`, `"recordIDs":["a"],"holdID"`, 1), false),
		"unknown field":          legalHoldRequest("/v1/audit-retention/legal-hold/update", strings.Replace(legalHoldUpdateBody, `"holdID"`, `"tenantID":"other","holdID"`, 1), true),
		"invalid hold ID":        legalHoldRequest("/v1/audit-retention/legal-hold/release", strings.Replace(legalHoldReleaseBody, "hold-1", "-hold", 1), false),
		"float version":          legalHoldRequest("/v1/audit-retention/legal-hold/release", strings.Replace(legalHoldReleaseBody, `"expectedVersion":2`, `"expectedVersion":2.0`, 1), false),
		"nanosecond instant":     legalHoldRequest("/v1/audit-retention/legal-hold/create", strings.Replace(legalHoldCreateBody, "00.5Z", "00.5000001Z", 1), true),
		"empty record list":      legalHoldRequest("/v1/audit-retention/legal-hold/update", strings.Replace(legalHoldUpdateBody, `["record-a","record-b"]`, `[]`, 1), true),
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
	if w := serveAuditPolicy(t, h, legalHoldRequest("/v1/audit-retention/legal-hold/release", legalHoldReleaseBody, false)); w.Code != http.StatusConflict {
		t.Fatalf("native conflict status=%d", w.Code)
	}
}
