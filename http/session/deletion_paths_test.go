package sessionhttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// deletionOperation returns one deletion route's own handler, below the
// router, so the route's own path, method and query checks answer.
func deletionOperation(t *testing.T, f *deletionFixture, operationID string) http.Handler {
	t.Helper()
	ops, err := sessionhttp.NewDeletionOperations(f.config)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range ops {
		if op.Record.OperationID == operationID {
			return op.Handler
		}
	}
	t.Fatal("missing deletion operation", operationID)
	return nil
}

func TestDeletionRoutesRefuseEachStageBeforeOrAtAdmission(t *testing.T) {
	admitTwice := func(f *deletionFixture) {
		request, confirm := f.config.Request, f.config.Confirm
		f.config.Request = func(ctx context.Context, in sessionhttp.DeletionRequestInput, admit sessionhttp.DeletionAdmit) (sessionhttp.DeletionRequestOutcome, error) {
			_ = admit(ctx, "tenant-a", "user-a")
			return request(ctx, in, admit)
		}
		f.config.Confirm = func(ctx context.Context, in sessionhttp.DeletionConfirmInput, admit sessionhttp.DeletionConfirmAdmit) (sessionhttp.DeletionConfirmOutcome, error) {
			_ = admit(ctx, "tenant-a", "user-a", f.request.CommandID)
			return confirm(ctx, in, admit)
		}
	}
	foreignTenant := func(f *deletionFixture) {
		f.config.Request = func(ctx context.Context, _ sessionhttp.DeletionRequestInput, admit sessionhttp.DeletionAdmit) (sessionhttp.DeletionRequestOutcome, error) {
			f.requests++
			return sessionhttp.DeletionRequestOutcome{}, admit(ctx, "tenant-b", "user-a")
		}
		f.config.Confirm = func(ctx context.Context, _ sessionhttp.DeletionConfirmInput, admit sessionhttp.DeletionConfirmAdmit) (sessionhttp.DeletionConfirmOutcome, error) {
			f.confirms++
			return sessionhttp.DeletionConfirmOutcome{}, admit(ctx, "tenant-b", "user-a", f.request.CommandID)
		}
	}
	for _, tc := range []struct {
		name        string
		confirm     bool
		body        string
		setup       func(*deletionFixture)
		mutate      func(*http.Request)
		status      int
		code, allow string
		retry       string
		owners      int
	}{
		{"request other path", false, deletionProofBody, nil, func(r *http.Request) { r.URL.Path = "/v1/deletion/requests" }, 404, "not_found", "", "", 0},
		{"confirm other method", true, `{"confirmationToken":"t"}`, nil, func(r *http.Request) { r.Method = http.MethodGet }, 405, "method_not_allowed", http.MethodPost, "", 0},
		{"request query", false, deletionProofBody, nil, func(r *http.Request) { r.URL.RawQuery = "x=1" }, 400, "invalid_request", "", "", 0},
		{"request foreign host", false, deletionProofBody, nil, func(r *http.Request) { r.Host = "foreign.example" }, 421, "misdirected_request", "", "", 0},
		{"confirm malformed cookie", true, `{"confirmationToken":"t"}`, nil, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, "invalid_request", "", "", 0},
		{"request bearer", false, deletionProofBody, nil, func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") }, 400, "invalid_request", "", "", 0},
		{"request duplicate cookie", false, deletionProofBody, nil, func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) }, 400, "invalid_request", "", "", 0},
		{"request missing synchronizer", false, deletionProofBody, nil, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403, "origin_or_csrf_denied", "", "", 0},
		{"confirm foreign Origin", true, `{"confirmationToken":"t"}`, nil, func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403, "origin_or_csrf_denied", "", "", 0},
		{"request missing retry key", false, deletionProofBody, nil, func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400, "invalid_request", "", "", 0},
		{"request extra field", false, strings.TrimSuffix(deletionProofBody, "}") + `,"reason":"x"}`, nil, nil, 400, "invalid_request", "", "", 0},
		{"request proof not an object", false, `{"proof":"AgICAgICAgICAgICAgICAg"}`, nil, nil, 400, "invalid_request", "", "", 0},
		{"confirm retry key", true, `{"confirmationToken":"t"}`, nil, func(r *http.Request) { r.Header.Set("Idempotency-Key", "Deletion-Key.1") }, 400, "invalid_request", "", "", 0},
		{"confirm empty token", true, `{"confirmationToken":""}`, nil, nil, 400, "invalid_request", "", "", 0},
		{"request zero proof instant", false, strings.Replace(deletionProofBody, `"issuedAt":"2026-12-23T12:00:00Z"`, `"issuedAt":"0001-01-01T00:00:00Z"`, 1), nil, nil, 400, "invalid_request", "", "", 0},
		{"request proof missing audience", false, strings.Replace(deletionProofBody, `"audience":"identity"`, `"subject":"user-a"`, 1), nil, nil, 400, "invalid_request", "", "", 0},
		{"request admits twice", false, deletionProofBody, admitTwice, nil, 503, "unavailable", "", "", 1},
		{"confirm admits twice", true, `{"confirmationToken":"t"}`, admitTwice, nil, 503, "unavailable", "", "", 1},
		{"request admits another tenant", false, deletionProofBody, foreignTenant, nil, 503, "unavailable", "", "", 1},
		{"confirm admits another tenant", true, `{"confirmationToken":"t"}`, foreignTenant, nil, 503, "unavailable", "", "", 1},
		{"request subject limited", false, deletionProofBody, func(f *deletionFixture) { f.base.backend.refuseAt = 1 }, nil, 429, "rate_limited", "", "1", 1},
		{"confirm subject limited", true, `{"confirmationToken":"t"}`, func(f *deletionFixture) { f.base.backend.refuseAt = 1 }, nil, 429, "rate_limited", "", "1", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeletionFixture(t)
			if tc.setup != nil {
				tc.setup(f)
			}
			r, operation := deletionRequestMessage(f, tc.body), "identity.deletion.request"
			if tc.confirm {
				r, operation = deletionConfirmMessage(f, tc.body), "identity.deletion.confirm"
			}
			if tc.mutate != nil {
				tc.mutate(r)
			}
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			deletionOperation(t, f, operation).ServeHTTP(w, r)
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != `{"error":"`+tc.code+`"}` || w.Header().Get("Allow") != tc.allow || w.Header().Get("Retry-After") != tc.retry ||
				f.requests+f.confirms != tc.owners || len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d allow=%q retry=%q owners=%d body=%s", w.Code, w.Header().Get("Allow"), w.Header().Get("Retry-After"), f.requests+f.confirms, w.Body.String())
			}
		})
	}
}

// An owner refusal raised after admission keeps its own status.
func TestDeletionConfirmMapsOwnerRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		body   string
	}{
		{"sole owner", identity.SoleOrganizationOwnerError{}, 409, `{"error":"sole_owner"}`},
		{"ownership unbounded", identity.OrganizationOwnershipUnboundedError{}, 409, `{"error":"ownership_unbounded"}`},
		{"invalid input", identity.InvalidInputError{}, 400, `{"error":"invalid_request"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeletionFixture(t)
			f.confirmErr = tc.err
			w := httptest.NewRecorder()
			deletionOperation(t, f, "identity.deletion.confirm").ServeHTTP(w, deletionConfirmMessage(f, `{"confirmationToken":"t"}`))
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != tc.body || f.confirms != 1 || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatalf("status=%d confirms=%d body=%s", w.Code, f.confirms, w.Body.String())
			}
		})
	}
}

func TestDeletionConstructionRefusesInvalidConfiguration(t *testing.T) {
	valid := newDeletionFixture(t)
	w := httptest.NewRecorder()
	deletionOperation(t, valid, "identity.deletion.request").ServeHTTP(w, deletionRequestMessage(valid, deletionProofBody))
	if w.Code != http.StatusOK {
		t.Fatal("unmutated deletion configuration did not serve", w.Code)
	}
	for name, mutate := range map[string]func(*sessionhttp.DeletionConfig){
		"no request owner": func(c *sessionhttp.DeletionConfig) { c.Request = nil },
		"no confirm owner": func(c *sessionhttp.DeletionConfig) { c.Confirm = nil },
		"no proofs":        func(c *sessionhttp.DeletionConfig) { c.Proofs = nil },
		"no limiter":       func(c *sessionhttp.DeletionConfig) { c.Rate = nil },
		"insecure origin":  func(c *sessionhttp.DeletionConfig) { c.Origin = "http://tenant.example" },
		"no duration":      func(c *sessionhttp.DeletionConfig) { c.MaximumDuration = 0 },
		"no cookie":        func(c *sessionhttp.DeletionConfig) { c.Cookie = session.CookiePolicy{} },
		"no tenant":        func(c *sessionhttp.DeletionConfig) { c.Network.TenantHosts = nil },
		"malformed origin": func(c *sessionhttp.DeletionConfig) { c.Origin = "https://other.example:bad" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newDeletionFixture(t)
			mutate(&f.config)
			if ops, err := sessionhttp.NewDeletionOperations(f.config); err == nil || ops != nil {
				t.Fatal("invalid deletion configuration constructed operations")
			}
		})
	}
}
