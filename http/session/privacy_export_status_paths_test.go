package sessionhttp_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func TestPrivacyExportStatusConstructionRefusesInvalidPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*sessionhttp.PrivacyExportStatusConfig)
	}{
		{"no reader", func(c *sessionhttp.PrivacyExportStatusConfig) { c.Read = nil }},
		{"no limiter", func(c *sessionhttp.PrivacyExportStatusConfig) { c.Rate = nil }},
		{"plaintext origin", func(c *sessionhttp.PrivacyExportStatusConfig) { c.Origin = "http://tenant.example" }},
		{"invalid cookie", func(c *sessionhttp.PrivacyExportStatusConfig) { c.Cookie = session.CookiePolicy{} }},
		{"no tenant hosts", func(c *sessionhttp.PrivacyExportStatusConfig) { c.Network.TenantHosts = nil }},
		{"origin with a path", func(c *sessionhttp.PrivacyExportStatusConfig) { c.Origin = "https://tenant.example/status" }},
		{"no duration", func(c *sessionhttp.PrivacyExportStatusConfig) { c.MaximumDuration = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPrivacyStatusFixture(t)
			tc.mutate(&f.config)
			op, err := sessionhttp.NewPrivacyExportStatusOperation(f.config)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || op.Handler != nil {
				t.Fatalf("err=%v handler=%v", err, op.Handler != nil)
			}
		})
	}
}

// oversizedStatusContributors returns the most contributors a status result
// may hold, each with a maximal owner of HTML characters that JSON escapes
// to six bytes, so the projection exceeds the 64 KiB response bound.
func oversizedStatusContributors() []identity.ContributorReceipt {
	out := make([]identity.ContributorReceipt, 0, 128)
	for i := range 128 {
		out = append(out, identity.ContributorReceipt{Owner: strings.Repeat("<", 125) + fmt.Sprintf("%03d", i), Status: identity.ContributorCompleted, Digest: [32]byte{1}})
	}
	return out
}

// Each stage refuses with its own status through the operation's own handler,
// before the router's path, method and Origin guards, and never discloses
// status metadata.
func TestPrivacyExportStatusRefusesEachStage(t *testing.T) {
	queued := `{"status":"queued","version":1,"contributors":[],"erasureStatus":"not-required"}` + "\n"
	admitThen := func(f *privacyStatusFixture, admit func(context.Context, identity.TenantID, sessionhttp.PrivacyExportStatusAdmit)) {
		f.config.Read = func(ctx context.Context, in sessionhttp.PrivacyExportStatusInput, a sessionhttp.PrivacyExportStatusAdmit) (identity.PrivacyExportStatusResult, error) {
			f.calls++
			admit(ctx, in.Source.TenantID, a)
			return f.result, nil
		}
	}
	for _, tc := range []struct {
		name          string
		mutate        func(*testing.T, *privacyStatusFixture, *http.Request)
		status        int
		body, allow   string
		reads, debits int
	}{
		{"same Origin", func(_ *testing.T, _ *privacyStatusFixture, r *http.Request) {
			r.Header.Set("Origin", "https://tenant.example")
		}, 200, queued, "", 1, 2},
		{"foreign Origin", func(_ *testing.T, _ *privacyStatusFixture, r *http.Request) {
			r.Header.Set("Origin", "https://other.example")
		}, 403, `{"error":"origin_denied"}` + "\n", "", 0, 0},
		{"other path", func(_ *testing.T, _ *privacyStatusFixture, r *http.Request) {
			r.URL.Path = "/v1/privacy-export/statuses"
		}, 404, `{"error":"not_found"}` + "\n", "", 0, 0},
		{"escaped path", func(_ *testing.T, _ *privacyStatusFixture, r *http.Request) {
			r.URL.RawPath = "/v1/privacy%2Dexport/status"
		}, 404, `{"error":"not_found"}` + "\n", "", 0, 0},
		{"other method", func(_ *testing.T, _ *privacyStatusFixture, r *http.Request) { r.Method = http.MethodPost }, 405, `{"error":"method_not_allowed"}` + "\n", http.MethodGet, 0, 0},
		{"malformed session token", func(_ *testing.T, _ *privacyStatusFixture, r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, `{"error":"invalid_request"}` + "\n", "", 0, 0},
		{"second admission ignored by the reader", func(_ *testing.T, f *privacyStatusFixture, _ *http.Request) {
			admitThen(f, func(ctx context.Context, tenant identity.TenantID, a sessionhttp.PrivacyExportStatusAdmit) {
				_ = a(ctx, tenant, "user-a")
				_ = a(ctx, tenant, "user-a")
			})
		}, 503, `{"error":"unavailable"}` + "\n", "", 1, 2},
		{"admission for another tenant ignored by the reader", func(_ *testing.T, f *privacyStatusFixture, _ *http.Request) {
			admitThen(f, func(ctx context.Context, _ identity.TenantID, a sessionhttp.PrivacyExportStatusAdmit) {
				_ = a(ctx, "tenant-b", "user-a")
			})
		}, 503, `{"error":"unavailable"}` + "\n", "", 1, 1},
		{"result for another job", func(t *testing.T, f *privacyStatusFixture, _ *http.Request) {
			other, err := identity.NewPrivacyExportJobID()
			if err != nil {
				t.Fatal(err)
			}
			f.result.ExportID = other
		}, 503, `{"error":"unavailable"}` + "\n", "", 1, 2},
		{"invalid result", func(_ *testing.T, f *privacyStatusFixture, _ *http.Request) { f.result.Version = 0 }, 503, `{"error":"unavailable"}` + "\n", "", 1, 2},
		{"projection over the response bound", func(t *testing.T, f *privacyStatusFixture, _ *http.Request) {
			f.result.Version, f.result.Status, f.result.ObjectState = 7, identity.PrivacyExportReady, "published"
			f.result.ExpiresAt = f.fixture.config.Now().Add(time.Hour).UTC().Truncate(time.Second)
			f.result.Contributors = oversizedStatusContributors()
			if f.result.Validate() != nil {
				t.Fatal("oversized status fixture is not a valid result")
			}
		}, 503, `{"error":"unavailable"}` + "\n", "", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPrivacyStatusFixture(t)
			r := privacyStatusRequest(f, "jobID="+string(f.job))
			tc.mutate(t, f, r)
			r.RequestURI = r.URL.RequestURI()
			op, err := sessionhttp.NewPrivacyExportStatusOperation(f.config)
			w := servePrivacyStatus(t, f, descriptorHandler(t, op, err), r)
			if w.Code != tc.status || w.Body.String() != tc.body || w.Header().Get("Allow") != tc.allow || f.calls != tc.reads || f.backend.calls != tc.debits {
				t.Fatalf("status=%d allow=%q reads=%d debits=%d body=%s", w.Code, w.Header().Get("Allow"), f.calls, f.backend.calls, w.Body.String())
			}
		})
	}
}
