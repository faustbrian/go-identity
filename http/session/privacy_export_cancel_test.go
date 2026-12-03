package sessionhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type privacyCancelFixture struct {
	*fixture
	config        sessionhttp.PrivacyExportCancelConfig
	backend       *privacyStatusRateBackend
	job           identity.PrivacyExportJobID
	csrf          session.CSRFToken
	csrfWire      string
	input         sessionhttp.PrivacyExportCancelInput
	result        identity.PrivacyExportCancelResult
	calls         int
	err           error
	skipAdmission bool
	admitTenant   identity.TenantID
}

func newPrivacyCancelFixture(t *testing.T) *privacyCancelFixture {
	t.Helper()
	base := newPrivacyStatusFixture(t)
	f := &privacyCancelFixture{fixture: base.fixture, backend: base.backend, job: base.job, admitTenant: "tenant-a",
		result: identity.PrivacyExportCancelResult{Status: identity.PrivacyExportCancelled, ErasureStatus: identity.PrivacyExportErasureNotRequired}}
	var err error
	f.csrf, err = session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	f.csrfWire, err = f.csrf.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	f.config = sessionhttp.PrivacyExportCancelConfig{
		Network: base.config.Network, Origin: base.config.Origin, Cookie: base.config.Cookie,
		Rate: base.config.Rate, MaximumDuration: time.Second,
		Cancel: func(ctx context.Context, in sessionhttp.PrivacyExportCancelInput, admit sessionhttp.PrivacyExportStatusAdmit) (identity.PrivacyExportCancelResult, error) {
			f.calls++
			f.input = in
			if _, ok := ctx.Deadline(); !ok {
				t.Error("privacy cancellation owner was not bounded")
			}
			if !f.skipAdmission {
				if err := admit(ctx, f.admitTenant, "user-a"); err != nil {
					return identity.PrivacyExportCancelResult{}, err
				}
			}
			return f.result, f.err
		},
	}
	return f
}

func privacyCancelHandler(t *testing.T, f *privacyCancelFixture) http.Handler {
	t.Helper()
	op, err := sessionhttp.NewPrivacyExportCancelOperation(f.config)
	if err != nil {
		t.Fatal("construct opt-in privacy cancellation operation", err)
	}
	h, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "Privacy cancellation", Version: "1"}}, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal("select privacy cancellation in real router", err)
	}
	return h
}

func privacyCancelRequest(f *privacyCancelFixture, body string) *http.Request {
	r := request(f.fixture, true)
	r.Method, r.URL.Path = http.MethodPost, "/v1/privacy-export/cancel"
	r.RequestURI = r.URL.RequestURI()
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", f.csrfWire)
	r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	return r
}

func servePrivacyCancel(t *testing.T, f *privacyCancelFixture, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("privacy cancellation changed cookie custody or enabled caching")
	}
	if strings.Contains(w.Body.String(), f.wire) || strings.Contains(w.Body.String(), f.csrfWire) {
		t.Fatal("privacy cancellation disclosed borrowed credentials")
	}
	return w
}

func TestPrivacyExportCancelPOSTBorrowsOriginalCookieCSRFAndExactIntent(t *testing.T) {
	f := newPrivacyCancelFixture(t)
	h := privacyCancelHandler(t, f)
	if f.calls != 0 || f.backend.calls != 0 {
		t.Fatal("constructing cancellation performed protected work or rate admission")
	}
	w := servePrivacyCancel(t, f, h, privacyCancelRequest(f, fmt.Sprintf(`{"jobID":%q,"expectedVersion":7}`, f.job)))
	if w.Code != http.StatusOK || f.calls != 1 || f.backend.calls != 2 || f.input.Intent.JobID != f.job || f.input.Intent.ExpectedVersion != 7 ||
		f.input.Origin != "https://tenant.example" || f.input.Source.TenantID != "tenant-a" || f.input.Source.Credential.Kind() != session.CredentialCookie {
		t.Fatal("cancellation lost original browser custody, exact intent or shared IP/subject admission", w.Code)
	}
	key, err := session.NewDigestKey(2, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(f.wire)
	if err != nil {
		t.Fatal(err)
	}
	wantCookie, err := token.Digest(key, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	gotCookie, err := f.input.Source.Credential.Digest(key, "tenant-a")
	if err != nil || !reflect.DeepEqual(gotCookie, wantCookie) {
		t.Fatal("cancellation replaced the original ordinary cookie", err)
	}
	csrfKey, err := session.NewCSRFKey(2, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	binding := session.CSRFBinding{TenantID: "tenant-a", SessionID: "session-a", SessionVersion: 1}
	wantCSRF, err := f.csrf.Digest(csrfKey, binding)
	if err != nil {
		t.Fatal(err)
	}
	gotCSRF, err := f.input.CSRF.Digest(csrfKey, binding)
	if err != nil || !reflect.DeepEqual(gotCSRF, wantCSRF) {
		t.Fatal("cancellation replaced the stored synchronizer input", err)
	}
	if _, err := json.Marshal(f.input); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("borrowed cancellation credentials became serializable", err)
	}
	var got map[string]any
	want := map[string]any{"status": "cancelled", "erasureStatus": "not-required"}
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("cancellation without an object did not return exactly the safe projection")
	}
}

func TestPrivacyExportCancelProjectsPendingCleanupWithoutAttestingErasure(t *testing.T) {
	f := newPrivacyCancelFixture(t)
	operation, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	f.result.ErasureStatus = identity.PrivacyExportErasurePending
	f.result.ErasureOperation = &identity.PrivacyExportErasureOperation{OperationID: operation, Generation: 3, ReconciliationRequired: true}
	w := servePrivacyCancel(t, f, privacyCancelHandler(t, f), privacyCancelRequest(f, fmt.Sprintf(`{"jobID":%q,"expectedVersion":7}`, f.job)))
	var got map[string]any
	want := map[string]any{"status": "cancelled", "erasureStatus": "erasure-pending", "erasureOperation": map[string]any{
		"operationID": string(operation), "generation": float64(3), "reconciliationRequired": true,
	}}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("cancellation changed unresolved cleanup or exposed bytes or storage selectors", w.Code)
	}
}

func TestPrivacyExportCancelRejectsInvalidIngressBeforeOwner(t *testing.T) {
	for _, body := range []string{
		`{"jobID":"{job}"}`, `{"jobID":"{job}","expectedVersion":0}`, `{"jobID":"{job}","expectedVersion":-1}`,
		`{"jobID":"{job}","expectedVersion":1.5}`, `{"jobID":"{job}","expectedVersion":"7"}`,
		`{"JobID":"{job}","expectedVersion":7}`, `{"jobID":"invalid","expectedVersion":7}`,
		`{"jobID":"{job}","expectedVersion":7,"userID":"other"}`, `{"jobID":"{job}","expectedVersion":7,"tenantID":"other"}`,
		`{"jobID":"{job}","expectedVersion":7,"objectID":"orphan"}`, `{"jobID":"{job}","expectedVersion":7,"idempotencyKey":"retry"}`,
		`{"jobID":"{job}","expectedVersion":7,"expectedVersion":7}`,
	} {
		t.Run(body, func(t *testing.T) {
			f := newPrivacyCancelFixture(t)
			body = strings.ReplaceAll(body, "{job}", string(f.job))
			w := servePrivacyCancel(t, f, privacyCancelHandler(t, f), privacyCancelRequest(f, body))
			if w.Code != http.StatusBadRequest || f.calls != 0 || f.backend.calls != 0 {
				t.Fatal("invalid cancellation fields reached owner or quota admission", w.Code)
			}
		})
	}
	for name, mutate := range map[string]func(*http.Request){
		"foreign Origin":    func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"missing Origin":    func(r *http.Request) { r.Header.Del("Origin") },
		"missing CSRF":      func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"invalid CSRF":      func(r *http.Request) { r.Header.Set("X-CSRF-Token", "invalid") },
		"retry key":         func(r *http.Request) { r.Header.Set("Idempotency-Key", "retry") },
		"missing cookie":    func(r *http.Request) { r.Header.Del("Cookie") },
		"bearer and cookie": func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"mapped other host": func(r *http.Request) { r.Host = "same-tenant.example" },
		"plaintext":         func(r *http.Request) { r.TLS = nil },
		"wrong method":      func(r *http.Request) { r.Method = http.MethodGet },
		"query scope":       func(r *http.Request) { r.URL.RawQuery = "userID=other"; r.RequestURI = r.URL.RequestURI() },
	} {
		t.Run(name, func(t *testing.T) {
			f := newPrivacyCancelFixture(t)
			r := privacyCancelRequest(f, fmt.Sprintf(`{"jobID":%q,"expectedVersion":7}`, f.job))
			mutate(r)
			w := servePrivacyCancel(t, f, privacyCancelHandler(t, f), r)
			if w.Code < 400 || f.calls != 0 || f.backend.calls != 0 {
				t.Fatal("invalid cancellation envelope reached owner or quota admission", w.Code)
			}
		})
	}
}

func TestPrivacyExportCancelRateAndOwnerRefusalsNeverPublishSuccess(t *testing.T) {
	for _, variant := range []struct {
		name   string
		change func(*privacyCancelFixture)
		status int
		calls  int
	}{
		{"IP quota refusal", func(f *privacyCancelFixture) { f.backend.refuseAt = 1 }, 429, 0},
		{"subject quota refusal", func(f *privacyCancelFixture) { f.backend.refuseAt = 2 }, 429, 1},
		{"native conflict", func(f *privacyCancelFixture) { f.err = identity.ConflictError{} }, 409, 1},
		{"native failure", func(f *privacyCancelFixture) { f.err = errors.New("private cancellation backend diagnostic") }, 503, 1},
		{"missing native admission", func(f *privacyCancelFixture) { f.skipAdmission = true }, 503, 1},
		{"wrong admitted tenant", func(f *privacyCancelFixture) { f.admitTenant = "tenant-other" }, 503, 1},
		{"invalid cleanup projection", func(f *privacyCancelFixture) { f.result.ErasureStatus = identity.PrivacyExportErasurePending }, 503, 1},
	} {
		t.Run(variant.name, func(t *testing.T) {
			f := newPrivacyCancelFixture(t)
			variant.change(f)
			w := servePrivacyCancel(t, f, privacyCancelHandler(t, f), privacyCancelRequest(f, fmt.Sprintf(`{"jobID":%q,"expectedVersion":7}`, f.job)))
			if w.Code != variant.status || f.calls != variant.calls || strings.Contains(w.Body.String(), `"erasureStatus"`) || strings.Contains(w.Body.String(), "private cancellation") {
				t.Fatal("cancellation refusal published success or private diagnostics", w.Code)
			}
			if variant.status == http.StatusTooManyRequests && w.Header().Get("Retry-After") == "" {
				t.Fatal("cancellation quota refusal omitted retry guidance")
			}
		})
	}
}

func TestPrivacyExportCancelIsAbsentUnlessExplicitlySelected(t *testing.T) {
	f := newPrivacyCancelFixture(t)
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "No privacy cancellation", Version: "1"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := servePrivacyCancel(t, f, h, privacyCancelRequest(f, fmt.Sprintf(`{"jobID":%q,"expectedVersion":7}`, f.job)))
	if w.Code != http.StatusNotFound || f.calls != 0 || f.backend.calls != 0 || len(doc.Operations()) != 0 {
		t.Fatal("unselected cancellation exposed work or public metadata", w.Code)
	}
}
