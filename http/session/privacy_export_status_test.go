package sessionhttp_test

import (
	"context"
	"encoding/json"
	"errors"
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
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

type privacyStatusRateBackend struct {
	transferDebit
	refuseAt int
}

func (b *privacyStatusRateBackend) AdmitAtomicStrict(ctx context.Context, req ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	got, err := b.transferDebit.AdmitAtomicStrict(ctx, req)
	if b.calls != b.refuseAt {
		return got, err
	}
	got.Allowed = false
	for i := range got.Decisions {
		got.Decisions[i].Allowed, got.Decisions[i].Remaining = false, 0
		got.Decisions[i].Reason, got.Decisions[i].RetryAfter = ratelimit.ReasonLimited, time.Second
	}
	return got, ratelimit.ErrRejected
}

type privacyStatusFixture struct {
	*fixture
	config        sessionhttp.PrivacyExportStatusConfig
	backend       *privacyStatusRateBackend
	job           identity.PrivacyExportJobID
	input         sessionhttp.PrivacyExportStatusInput
	result        identity.PrivacyExportStatusResult
	calls         int
	err           error
	skipAdmission bool
}

func newPrivacyStatusFixture(t *testing.T) *privacyStatusFixture {
	t.Helper()
	f := &privacyStatusFixture{fixture: newFixture(t, session.CredentialCookie), backend: &privacyStatusRateBackend{}}
	job, err := identity.NewPrivacyExportJobID()
	if err != nil {
		t.Fatal(err)
	}
	f.job = job
	f.result = identity.PrivacyExportStatusResult{ExportID: job, Version: 1, Status: identity.PrivacyExportQueued,
		Contributors: []identity.ContributorReceipt{}, ErasureStatus: identity.PrivacyExportErasureNotRequired}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: f.backend, Namespace: "privacy-export-status-http", Key: [32]byte{1}, Now: f.fixture.config.Now, MaximumDuration: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	f.config = sessionhttp.PrivacyExportStatusConfig{
		Network: f.fixture.config.Network, Origin: "https://tenant.example", Cookie: f.fixture.config.Cookie,
		Rate: rate, MaximumDuration: time.Second,
		Read: func(ctx context.Context, in sessionhttp.PrivacyExportStatusInput, admit sessionhttp.PrivacyExportStatusAdmit) (identity.PrivacyExportStatusResult, error) {
			f.calls++
			f.input = in
			if _, ok := ctx.Deadline(); !ok {
				t.Error("privacy status native read was not bounded")
			}
			if !f.skipAdmission {
				if err := admit(ctx, in.Source.TenantID, "user-a"); err != nil {
					return identity.PrivacyExportStatusResult{}, err
				}
			}
			return f.result, f.err
		},
	}
	f.config.Network.TenantHosts = append(f.config.Network.TenantHosts, identityhttp.TenantHost{Host: "same-tenant.example", TenantID: "tenant-a"})
	return f
}

func privacyStatusHandler(t *testing.T, f *privacyStatusFixture) http.Handler {
	t.Helper()
	op, err := sessionhttp.NewPrivacyExportStatusOperation(f.config)
	if err != nil {
		t.Fatal("construct opt-in privacy status operation", err)
	}
	h, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "Privacy status", Version: "1"}}, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal("select privacy status in the real router", err)
	}
	return h
}

func privacyStatusRequest(f *privacyStatusFixture, query string) *http.Request {
	r := request(f.fixture, true)
	r.URL.Path, r.URL.RawQuery = "/v1/privacy-export/status", query
	r.RequestURI = r.URL.RequestURI()
	return r
}

func servePrivacyStatus(t *testing.T, f *privacyStatusFixture, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("privacy status changed cookie custody or enabled caching")
	}
	if strings.Contains(w.Body.String(), f.wire) {
		t.Fatal("privacy status disclosed its borrowed cookie")
	}
	return w
}

func TestPrivacyExportStatusGETUsesOriginalCookieWithoutCSRFOrOriginHeader(t *testing.T) {
	f := newPrivacyStatusFixture(t)
	h := privacyStatusHandler(t, f)
	if f.calls != 0 || f.backend.calls != 0 {
		t.Fatal("status construction performed native lookup or rate admission")
	}
	w := servePrivacyStatus(t, f, h, privacyStatusRequest(f, "jobID="+string(f.job)))
	if w.Code != http.StatusOK || f.calls != 1 || f.backend.calls != 2 || f.input.JobID != f.job ||
		f.input.Origin != "https://tenant.example" || f.input.Source.TenantID != "tenant-a" || f.input.Source.Credential.Kind() != session.CredentialCookie {
		t.Fatal("status GET lost original host, job, cookie or shared IP/subject admission", w.Code)
	}
	key, err := session.NewDigestKey(2, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(f.wire)
	if err != nil {
		t.Fatal(err)
	}
	wantDigest, err := token.Digest(key, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	gotDigest, err := f.input.Source.Credential.Digest(key, "tenant-a")
	if err != nil || !reflect.DeepEqual(gotDigest, wantDigest) {
		t.Fatal("status replaced the original ordinary cookie", err)
	}
	var got map[string]any
	want := map[string]any{"status": "queued", "version": float64(1), "contributors": []any{}, "erasureStatus": "not-required"}
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("queued status did not expose exactly the safe projection with an empty contributor array")
	}
}

func TestPrivacyExportStatusProjectsReadyAndErasureMetadataWithoutNativeSelectors(t *testing.T) {
	for _, state := range []string{"ready", "erasure-pending"} {
		t.Run(state, func(t *testing.T) {
			f := newPrivacyStatusFixture(t)
			f.result.Version, f.result.Status, f.result.ObjectState = 7, identity.PrivacyExportReady, "published"
			f.result.ExpiresAt = f.fixture.config.Now().Add(time.Hour)
			f.result.Contributors = []identity.ContributorReceipt{
				{Owner: "identity", Status: identity.ContributorCompleted, Digest: [32]byte{1}},
				{Owner: "organization", Status: identity.ContributorOmitted, Digest: [32]byte{2}, OmissionReason: "not-applicable"},
			}
			if state == "erasure-pending" {
				operation, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				f.result.Status, f.result.ObjectState, f.result.ErasureStatus = identity.PrivacyExportCancelled, "erasure-pending", identity.PrivacyExportErasurePending
				f.result.ErasureOperation = &identity.PrivacyExportErasureOperation{OperationID: operation, Generation: 2, ReconciliationRequired: true}
			}
			w := servePrivacyStatus(t, f, privacyStatusHandler(t, f), privacyStatusRequest(f, "jobID="+string(f.job)))
			var got map[string]json.RawMessage
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
				t.Fatal("status did not return valid public metadata", w.Code)
			}
			for name := range got {
				switch name {
				case "status", "version", "objectState", "contributors", "erasureStatus", "expiresAt", "erasureOperation":
				default:
					t.Fatal("status exposed a native selector or field outside the public projection")
				}
			}
			var status identity.PrivacyExportStatus
			var version uint64
			var objectState string
			var expiry time.Time
			var erasure identity.PrivacyExportErasureStatus
			var contributors []map[string]string
			wantContributors := []map[string]string{
				{"owner": "identity", "status": "completed", "digest": "01" + strings.Repeat("00", 31)},
				{"owner": "organization", "status": "omitted", "digest": "02" + strings.Repeat("00", 31), "omissionReason": "not-applicable"},
			}
			if json.Unmarshal(got["status"], &status) != nil || json.Unmarshal(got["version"], &version) != nil ||
				json.Unmarshal(got["objectState"], &objectState) != nil || objectState != f.result.ObjectState ||
				json.Unmarshal(got["expiresAt"], &expiry) != nil || json.Unmarshal(got["erasureStatus"], &erasure) != nil ||
				json.Unmarshal(got["contributors"], &contributors) != nil || status != f.result.Status || version != 7 ||
				!expiry.Equal(f.result.ExpiresAt) || erasure != f.result.ErasureStatus || !reflect.DeepEqual(contributors, wantContributors) {
				t.Fatal("status changed exact job, expiry, contributor or erasure metadata")
			}
			if state == "erasure-pending" {
				var operation struct {
					OperationID            identity.CommandID `json:"operationID"`
					Generation             uint64             `json:"generation"`
					ReconciliationRequired bool               `json:"reconciliationRequired"`
				}
				if json.Unmarshal(got["erasureOperation"], &operation) != nil || operation.OperationID != f.result.ErasureOperation.OperationID || operation.Generation != 2 || !operation.ReconciliationRequired {
					t.Fatal("status changed the original erasure operation")
				}
			} else if _, present := got["erasureOperation"]; present {
				t.Fatal("ready status fabricated an erasure operation")
			}
		})
	}
}

func TestPrivacyExportStatusRejectsInvalidQueryAndEnvelopeBeforeNativeLookup(t *testing.T) {
	for _, query := range []string{"", "jobID=", "jobID=invalid", "JobID={job}", "jobID={job}&jobID={job}", "jobID={job}&unknown=1", "jobID={job}&tenantID=other", "jobID={job}&userID=other", "jobID=%zz"} {
		t.Run(query, func(t *testing.T) {
			f := newPrivacyStatusFixture(t)
			selectedQuery := strings.ReplaceAll(query, "{job}", string(f.job))
			w := servePrivacyStatus(t, f, privacyStatusHandler(t, f), privacyStatusRequest(f, selectedQuery))
			if w.Code != http.StatusBadRequest || f.calls != 0 {
				t.Fatal("invalid status query reached the native owner", w.Code)
			}
		})
	}
	for name, mutate := range map[string]func(*http.Request){
		"foreign Origin":    func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"retry key":         func(r *http.Request) { r.Header.Set("Idempotency-Key", "retry") },
		"missing cookie":    func(r *http.Request) { r.Header.Del("Cookie") },
		"duplicate cookie":  func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) },
		"bearer and cookie": func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"unmapped host":     func(r *http.Request) { r.Host = "other.example" },
		"mapped other host": func(r *http.Request) { r.Host = "same-tenant.example" },
		"plaintext":         func(r *http.Request) { r.TLS = nil },
		"body":              func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("x")); r.ContentLength = 1 },
		"wrong method":      func(r *http.Request) { r.Method = http.MethodPost },
	} {
		t.Run(name, func(t *testing.T) {
			f := newPrivacyStatusFixture(t)
			r := privacyStatusRequest(f, "jobID="+string(f.job))
			mutate(r)
			w := servePrivacyStatus(t, f, privacyStatusHandler(t, f), r)
			if w.Code < 400 || f.calls != 0 || strings.Contains(w.Body.String(), `"contributors"`) {
				t.Fatal("invalid status envelope reached native lookup or disclosed metadata", w.Code)
			}
		})
	}
}

func TestPrivacyExportStatusRateOrOwnerRefusalNeverReleasesMetadata(t *testing.T) {
	for _, variant := range []struct {
		name   string
		change func(*privacyStatusFixture)
		status int
		calls  int
	}{
		{"IP quota refusal", func(f *privacyStatusFixture) { f.backend.refuseAt = 1 }, 429, 0},
		{"subject quota refusal", func(f *privacyStatusFixture) { f.backend.refuseAt = 2 }, 429, 1},
		{"native refusal", func(f *privacyStatusFixture) { f.err = identity.ForbiddenError{} }, 403, 1},
		{"native failure", func(f *privacyStatusFixture) { f.err = errors.New("private status backend diagnostic") }, 503, 1},
		{"missing native admission", func(f *privacyStatusFixture) { f.skipAdmission = true }, 503, 1},
	} {
		t.Run(variant.name, func(t *testing.T) {
			f := newPrivacyStatusFixture(t)
			variant.change(f)
			w := servePrivacyStatus(t, f, privacyStatusHandler(t, f), privacyStatusRequest(f, "jobID="+string(f.job)))
			if w.Code != variant.status || f.calls != variant.calls || strings.Contains(w.Body.String(), `"contributors"`) || strings.Contains(w.Body.String(), "private status") {
				t.Fatal("status refusal disclosed metadata or lost its failure", w.Code)
			}
			if variant.status == http.StatusTooManyRequests && w.Header().Get("Retry-After") == "" {
				t.Fatal("status quota refusal omitted retry guidance")
			}
		})
	}
}

func TestPrivacyExportStatusIsAbsentUnlessExplicitlySelected(t *testing.T) {
	f := newPrivacyStatusFixture(t)
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "No privacy status", Version: "1"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := servePrivacyStatus(t, f, h, privacyStatusRequest(f, "jobID="+string(f.job)))
	if w.Code != http.StatusNotFound || f.calls != 0 || f.backend.calls != 0 || len(doc.Operations()) != 0 {
		t.Fatal("unselected status operation exposed public work or metadata", w.Code)
	}
}

func TestPrivacyExportStatusDocumentsRouterOriginDenials(t *testing.T) {
	f := newPrivacyStatusFixture(t)
	op, err := sessionhttp.NewPrivacyExportStatusOperation(f.config)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Responses map[string]struct {
			Content map[string]json.RawMessage `json:"content"`
		} `json:"responses"`
	}
	if err := json.Unmarshal(op.Wire.Definition, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.Responses["403"].Content["application/json"] == nil ||
		wire.Responses["403"].Content["text/plain"] == nil ||
		wire.Responses["400"].Content["text/plain"] == nil ||
		wire.Responses["408"].Content != nil {
		t.Fatal("wire does not match the canonical router's redacted Origin denial")
	}
}
