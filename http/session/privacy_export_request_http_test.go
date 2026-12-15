package sessionhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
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

type privacyRequestFixture struct {
	base                                   *privacyCancelFixture
	config                                 sessionhttp.PrivacyExportRequestConfig
	input                                  sessionhttp.PrivacyExportRequestInput
	result                                 identity.PrivacyExportResult
	err                                    error
	calls                                  int
	skipAdmission, panicOwner, cancelOwner bool
	admitTenant                            identity.TenantID
}

func newPrivacyRequestFixture(t *testing.T) *privacyRequestFixture {
	t.Helper()
	base := newPrivacyCancelFixture(t)
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	f := &privacyRequestFixture{base: base, admitTenant: "tenant-a", result: identity.PrivacyExportResult{
		CommandID: command, CommitOutcome: identity.CommitOutcomeCommitted, ExportID: base.job, Status: identity.PrivacyExportQueued,
	}}
	f.config = sessionhttp.PrivacyExportRequestConfig{
		Network: base.config.Network, Origin: base.config.Origin, Cookie: base.config.Cookie, Rate: base.config.Rate, MaximumDuration: time.Second,
		Request: func(ctx context.Context, in sessionhttp.PrivacyExportRequestInput, admit sessionhttp.PrivacyExportStatusAdmit) (identity.PrivacyExportResult, error) {
			f.calls++
			f.input = in
			if _, ok := ctx.Deadline(); !ok {
				t.Error("privacy request owner was not bounded")
			}
			if in.Password.Len() == 0 {
				t.Error("wire-only credential was destroyed before native invocation")
			}
			if f.panicOwner {
				panic("synthetic owner failure")
			}
			if !f.skipAdmission {
				if err := admit(ctx, f.admitTenant, "user-a"); err != nil {
					return identity.PrivacyExportResult{}, err
				}
			}
			if f.cancelOwner {
				<-ctx.Done()
				return f.result, ctx.Err()
			}
			return f.result, f.err
		},
	}
	return f
}

func privacyRequestHTTP(t *testing.T, f *privacyRequestFixture) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	op, err := sessionhttp.NewPrivacyExportRequestOperation(f.config)
	if err != nil {
		t.Fatal("construct selected privacy request operation", err)
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "Privacy request", Version: "1"}}, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal("select privacy request in real router", err)
	}
	return h, doc
}

func privacyRequestHTTPMessage(f *privacyRequestFixture) *http.Request {
	r := privacyCancelRequest(f.base, `{"scope":"subject","format":"identity-portable-json-v1","password":"synthetic-request-credential"}`)
	r.URL.Path = "/v1/privacy-export/request"
	r.RequestURI = r.URL.RequestURI()
	r.Header.Set("Idempotency-Key", "Original-Retry_Key.1")
	return r
}

func assertPrivacyRequestHTTPResponse(t *testing.T, f *privacyRequestFixture, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("privacy request enabled caching or changed cookie custody")
	}
	for _, secret := range []string{f.base.wire, f.base.csrfWire, "Original-Retry_Key.1", "synthetic-request-credential", "synthetic private diagnostic"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("privacy request disclosed borrowed credentials or private diagnostics")
		}
	}
	if f.calls > 0 && f.input.Password.Len() != 0 {
		t.Fatal("borrowed password survived native callback completion")
	}
}

func TestPrivacyExportRequestHTTPReturnsOnlyAcknowledgedQueuedJob(t *testing.T) {
	f := newPrivacyRequestFixture(t)
	h, _ := privacyRequestHTTP(t, f)
	if f.calls != 0 || f.base.backend.calls != 0 {
		t.Fatal("construction performed protected work")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, privacyRequestHTTPMessage(f))
	assertPrivacyRequestHTTPResponse(t, f, w)
	var got map[string]any
	want := map[string]any{"commandID": string(f.result.CommandID), "commitOutcome": "committed", "jobID": string(f.result.ExportID), "status": "queued"}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) || f.calls != 1 || f.base.backend.calls != 2 {
		t.Fatal("HTTP request did not return exactly the acknowledged opaque job", w.Code)
	}
	if f.input.Source.TenantID != "tenant-a" || f.input.Origin != "https://tenant.example" || f.input.Network.ClientIP().String() != "198.51.100.7" || f.input.ExportFormat != "identity-portable-json-v1" || f.input.Scope != "subject" {
		t.Fatal("HTTP request replaced trusted network facts or closed domain intent")
	}
	if f.input.Cookie.Token() != f.base.wire {
		t.Fatal("password owner did not receive the original cookie credential")
	}
}

func TestPrivacyExportRequestHTTPRepeatedAttemptsKeepExactNativeKeyAndChargeBothBudgets(t *testing.T) {
	f := newPrivacyRequestFixture(t)
	h, _ := privacyRequestHTTP(t, f)
	key, err := identity.NewIdempotencyKey([]byte("Original-Retry_Key.1"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := key.Digest([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, privacyRequestHTTPMessage(f))
		assertPrivacyRequestHTTPResponse(t, f, w)
		got, err := f.input.Key.Digest([32]byte{1})
		if w.Code != 200 || err != nil || got != want {
			t.Fatal("transport replaced an original retry key", w.Code)
		}
	}
	if f.calls != 2 || f.base.backend.calls != 4 {
		t.Fatal("repeated keyed attempts bypassed native handling or shared budgets")
	}
}

func TestPrivacyExportRequestHTTPMissingWirePasswordStopsBeforeAdmission(t *testing.T) {
	f := newPrivacyRequestFixture(t)
	h, _ := privacyRequestHTTP(t, f)
	r := privacyCancelRequest(f.base, `{"scope":"subject","format":"identity-portable-json-v1"}`)
	r.URL.Path, r.RequestURI = "/v1/privacy-export/request", "/v1/privacy-export/request"
	r.Header.Set("Idempotency-Key", "Original-Retry_Key.1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertPrivacyRequestHTTPResponse(t, f, w)
	if w.Code != 400 || f.calls != 0 || f.base.backend.calls != 0 {
		t.Fatal("missing wire-only credential reached protected work", w.Code)
	}
}

func TestPrivacyExportRequestHTTPFailureKeepsKnownObservationWithoutJob(t *testing.T) {
	for _, scenario := range []struct {
		name    string
		change  func(*privacyRequestFixture)
		status  int
		outcome string
	}{
		{"native unavailable after commit", func(f *privacyRequestFixture) { f.err = errors.New("synthetic private diagnostic") }, 503, "committed"},
		{"unknown commit", func(f *privacyRequestFixture) {
			f.result.CommitOutcome = identity.CommitOutcomeUnknown
			f.err = identity.UnknownCommitError{CommandID: f.result.CommandID}
		}, 503, "unknown"},
		{"conflict", func(f *privacyRequestFixture) {
			f.result.CommitOutcome = identity.CommitOutcomeConflict
			f.err = identity.ConflictError{}
		}, 409, "conflict"},
		{"denied disclosure", func(f *privacyRequestFixture) { f.err = identity.ForbiddenError{} }, 403, "committed"},
		{"invalid job projection", func(f *privacyRequestFixture) { f.result.ExportID = "invalid" }, 503, "committed"},
		{"ready is not request admission", func(f *privacyRequestFixture) { f.result.Status = identity.PrivacyExportReady }, 503, "committed"},
		{"missing native admission", func(f *privacyRequestFixture) { f.skipAdmission = true }, 503, "committed"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f := newPrivacyRequestFixture(t)
			scenario.change(f)
			h, _ := privacyRequestHTTP(t, f)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, privacyRequestHTTPMessage(f))
			assertPrivacyRequestHTTPResponse(t, f, w)
			var got map[string]any
			if w.Code != scenario.status || json.Unmarshal(w.Body.Bytes(), &got) != nil || got["commandID"] != string(f.result.CommandID) || got["commitOutcome"] != scenario.outcome || got["error"] == nil || got["jobID"] != nil || got["status"] != nil || len(got) != 3 {
				t.Fatal("failed request invented success, lost known outcome or disclosed a job", w.Code)
			}
		})
	}
}

func TestPrivacyExportRequestHTTPRatePanicAndCancellationDestroyPassword(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*privacyRequestFixture)
		status int
		calls  int
	}{
		{"IP refusal", func(f *privacyRequestFixture) { f.base.backend.refuseAt = 1 }, 429, 0},
		{"subject refusal", func(f *privacyRequestFixture) { f.base.backend.refuseAt = 2 }, 429, 1},
		{"wrong admitted tenant", func(f *privacyRequestFixture) { f.admitTenant = "tenant-other" }, 503, 1},
		{"owner panic", func(f *privacyRequestFixture) { f.panicOwner = true }, 503, 1},
		{"owner cancellation", func(f *privacyRequestFixture) { f.cancelOwner = true; f.config.MaximumDuration = time.Millisecond }, 503, 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f := newPrivacyRequestFixture(t)
			scenario.change(f)
			h, _ := privacyRequestHTTP(t, f)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, privacyRequestHTTPMessage(f))
			assertPrivacyRequestHTTPResponse(t, f, w)
			if w.Code != scenario.status || f.calls != scenario.calls || strings.Contains(w.Body.String(), `"jobID"`) {
				t.Fatal("refused request released a job or reached forbidden work", w.Code)
			}
			if scenario.status == 429 && w.Header().Get("Retry-After") == "" {
				t.Fatal("rate refusal lost retry guidance")
			}
		})
	}
}

func TestPrivacyExportRequestHTTPWireValidatesActualSelectedResponses(t *testing.T) {
	f := newPrivacyRequestFixture(t)
	h, doc := privacyRequestHTTP(t, f)
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, denied := range []bool{false, true} {
		if denied {
			f.err = identity.ForbiddenError{}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, privacyRequestHTTPMessage(f))
		assertPrivacyRequestHTTPResponse(t, f, w)
		node := parsed.Raw()
		for _, key := range []string{"paths", "/v1/privacy-export/request", "post", "responses", strconv.Itoa(w.Code), "content", "application/json", "schema"} {
			var ok bool
			node, ok = node.Lookup(key)
			if !ok {
				t.Fatal("selected wire omitted an actual response schema")
			}
		}
		instance, err := parse.JSON(t.Context(), bytes.NewReader(w.Body.Bytes()), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
		if err != nil || !report.Valid() {
			t.Fatal("OpenAPI rejected the actual selected privacy request response", err)
		}
	}
}

func TestPrivacyExportRequestHTTPSelectionIsExplicit(t *testing.T) {
	f := newPrivacyRequestFixture(t)
	h, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "No privacy request", Version: "1"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, privacyRequestHTTPMessage(f))
	assertPrivacyRequestHTTPResponse(t, f, w)
	if w.Code != 404 || f.calls != 0 || f.base.backend.calls != 0 {
		t.Fatal("unselected request exposed an operation")
	}
}
