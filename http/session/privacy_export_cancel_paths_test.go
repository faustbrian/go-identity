package sessionhttp_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func TestPrivacyExportCancelConstructionRefusesInvalidPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*sessionhttp.PrivacyExportCancelConfig)
	}{
		{"no owner", func(c *sessionhttp.PrivacyExportCancelConfig) { c.Cancel = nil }},
		{"no limiter", func(c *sessionhttp.PrivacyExportCancelConfig) { c.Rate = nil }},
		{"plaintext origin", func(c *sessionhttp.PrivacyExportCancelConfig) { c.Origin = "http://tenant.example" }},
		{"invalid cookie", func(c *sessionhttp.PrivacyExportCancelConfig) { c.Cookie = session.CookiePolicy{} }},
		{"no tenant hosts", func(c *sessionhttp.PrivacyExportCancelConfig) { c.Network.TenantHosts = nil }},
		{"origin with a path", func(c *sessionhttp.PrivacyExportCancelConfig) { c.Origin = "https://tenant.example/cancel" }},
		{"no duration", func(c *sessionhttp.PrivacyExportCancelConfig) { c.MaximumDuration = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPrivacyCancelFixture(t)
			tc.mutate(&f.config)
			op, err := sessionhttp.NewPrivacyExportCancelOperation(f.config)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || op.Handler != nil {
				t.Fatalf("err=%v handler=%v", err, op.Handler != nil)
			}
		})
	}
}

// Each stage refuses with its own status through the operation's own handler,
// below the router's path, method and host guards, before the owner runs.
func TestPrivacyExportCancelRefusesEachStage(t *testing.T) {
	for _, tc := range []struct {
		name          string
		mutate        func(*privacyCancelFixture, *http.Request)
		status        int
		body, allow   string
		owner, debits int
	}{
		{"valid", func(*privacyCancelFixture, *http.Request) {}, 200, `{"status":"cancelled","erasureStatus":"not-required"}` + "\n", "", 1, 2},
		{"other path", func(_ *privacyCancelFixture, r *http.Request) { r.URL.Path = "/v1/privacy-export/cancels" }, 404, `{"error":"not_found"}` + "\n", "", 0, 0},
		{"escaped path", func(_ *privacyCancelFixture, r *http.Request) { r.URL.RawPath = "/v1/privacy%2Dexport/cancel" }, 404, `{"error":"not_found"}` + "\n", "", 0, 0},
		{"other method", func(_ *privacyCancelFixture, r *http.Request) { r.Method = http.MethodPut }, 405, `{"error":"method_not_allowed"}` + "\n", http.MethodPost, 0, 0},
		{"mapped other host", func(_ *privacyCancelFixture, r *http.Request) { r.Host = "same-tenant.example" }, 421, `{"error":"misdirected_request"}` + "\n", "", 0, 0},
		{"duplicate cookie", func(_ *privacyCancelFixture, r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) }, 400, `{"error":"invalid_request"}` + "\n", "", 0, 0},
		{"malformed session token", func(_ *privacyCancelFixture, r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, `{"error":"invalid_request"}` + "\n", "", 0, 0},
		{"unknown commit", func(f *privacyCancelFixture, _ *http.Request) { f.err = identity.UnknownCommitError{} }, 503, `{"error":"unknown_commit"}` + "\n", "", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPrivacyCancelFixture(t)
			r := privacyCancelRequest(f, fmt.Sprintf(`{"jobID":%q,"expectedVersion":7}`, f.job))
			tc.mutate(f, r)
			r.RequestURI = r.URL.RequestURI()
			op, err := sessionhttp.NewPrivacyExportCancelOperation(f.config)
			w := servePrivacyCancel(t, f, descriptorHandler(t, op, err), r)
			if w.Code != tc.status || w.Body.String() != tc.body || w.Header().Get("Allow") != tc.allow || f.calls != tc.owner || f.backend.calls != tc.debits {
				t.Fatalf("status=%d allow=%q owner=%d debits=%d body=%s", w.Code, w.Header().Get("Allow"), f.calls, f.backend.calls, w.Body.String())
			}
		})
	}
}

// A request that ends after the owner answered but before the response is
// written answers unavailable instead of publishing the cancellation.
func TestPrivacyExportCancelEndedBeforeResponseIsUnavailable(t *testing.T) {
	f := newPrivacyCancelFixture(t)
	r := privacyCancelRequest(f, fmt.Sprintf(`{"jobID":%q,"expectedVersion":7}`, f.job))
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	steps := 0
	restore := sessionhttp.SetPrivacyExportCancelResponseStep(func() { steps++; cancel() })
	defer restore()
	w := servePrivacyCancel(t, f, privacyCancelHandler(t, f), r.WithContext(ctx))
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || steps != 1 || f.calls != 1 || f.backend.calls != 2 {
		t.Fatalf("status=%d steps=%d owner=%d debits=%d body=%s", w.Code, steps, f.calls, f.backend.calls, w.Body.String())
	}
}
