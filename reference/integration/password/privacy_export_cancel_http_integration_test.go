//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
)

func commitSelectedPrivacyExportHTTPCancel(t *testing.T, ctx context.Context, pool *database.Pool, owner *sessionpg.PrivacyExportCanceller, statusOwner *sessionpg.PrivacyExportStatusReader, original sessionpg.PrivacyExportCancellationRequest, cookieWire, csrfWire string) identity.PrivacyExportCancelResult {
	t.Helper()
	const path = "/v1/privacy-export/cancel"
	origin, err := url.Parse(original.Origin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" {
		t.Fatal("cancellation requires the original HTTPS origin", err)
	}
	if csrfWire == "" {
		t.Fatal("HTTP cancellation requires the transferred original synchronizer")
	}
	// The preceding download journey installed these shared rate migrations.
	backend, err := ratepg.NewStrict(pool.Raw(), ratepg.StrictOptions{Options: ratepg.Options{
		Timeout: time.Second, LockTimeout: time.Second, Clock: ratepg.ServerClock,
	}, RollbackTimeout: time.Second})
	if err != nil {
		t.Fatal("compose the existing primary shared rate owner", err)
	}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: backend, Namespace: "privacy-cancel-http-native", Key: [32]byte{106}, Now: time.Now, MaximumDuration: time.Second,
	})
	if err != nil {
		t.Fatal("compose shared admission", err)
	}
	defer rate.Close()
	atomicCount := func() int {
		t.Helper()
		var count int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.rate_limit_atomic_commands`).Scan(&count); err != nil {
			t.Fatal("read primary cancellation admission receipts", err)
		}
		return count
	}
	const cookieName = "__Host-identity_session"
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: cookieName, SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	network := identityhttp.NetworkConfig{
		Limits:               identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 16384, MaximumDecodedBytes: 16384, MaximumFields: 16, MaximumDepth: 4},
		MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: origin.Host, TenantID: original.Source.TenantID}},
	}
	policy := identityhttp.TransportPolicy{Network: network, HandlerTimeout: 5 * time.Second,
		Document: identityhttp.DocumentConfig{Title: "Native privacy cancellation", Version: "1"}}
	cancelCfg := reference.PrivacyExportCancelHTTPConfig{Network: network, Origin: identityhttp.Origin(original.Origin),
		Cookie: cookie, Rate: rate, MaximumDuration: policy.HandlerTimeout, Owner: owner}
	cancelOnly, err := reference.NewPrivacyExportCancelHTTPFeature(cancelCfg)
	if err != nil || len(cancelOnly.Operations()) != 1 {
		t.Fatal("cancellation must be independently selectable", err)
	}
	cancelCfg.Origin = "https://another.example.test"
	if denied, err := reference.NewPrivacyExportCancelHTTPFeature(cancelCfg); err == nil || len(denied.Operations()) != 0 {
		t.Fatal("mismatched native origin advertised cancellation", err)
	}
	statusCfg := reference.PrivacyExportStatusHTTPConfig{Network: network, Origin: identityhttp.Origin(original.Origin),
		Cookie: cookie, Rate: rate, MaximumDuration: policy.HandlerTimeout, Owner: statusOwner}
	statusOnly, err := reference.NewPrivacyExportStatusHTTPFeature(statusCfg)
	if err != nil {
		t.Fatal("select status without cancellation", err)
	}
	disabled, _, err := identityhttp.NewRouter(policy, statusOnly.Operations(), nil)
	if err != nil {
		t.Fatal("compose status without cancellation", err)
	}
	statusCfg.Canceller = owner
	combined, err := reference.NewPrivacyExportStatusHTTPFeature(statusCfg)
	if err != nil || len(combined.Operations()) != 2 {
		t.Fatal("compose status and cancellation without downloads", err)
	}
	h, doc, err := identityhttp.NewRouter(policy, combined.Operations(), nil)
	if err != nil || len(doc.Operations()) != 2 {
		t.Fatal("compose documented status and cancellation router", err)
	}
	send := func(h http.Handler, csrf, requestOrigin, retry string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]any{"jobID": original.Intent.JobID, "expectedVersion": original.Intent.ExpectedVersion})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)).WithContext(ctx)
		r.Host, r.RemoteAddr, r.TLS = origin.Host, "198.51.100.91:1234", &tls.ConnectionState{}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", requestOrigin)
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if retry != "" {
			r.Header.Set("Idempotency-Key", retry)
		}
		r.AddCookie(&http.Cookie{Name: cookieName, Value: cookieWire})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatal("cancellation changed cookie or cache custody")
		}
		return w
	}
	if w := send(disabled, csrfWire, original.Origin, ""); w.Code != http.StatusNotFound {
		t.Fatal("status without the cancellation option advertised a write", w.Code)
	}
	for _, row := range []struct {
		csrf, origin, retry string
		want                int
	}{
		{"", original.Origin, "", http.StatusForbidden},
		{csrfWire, "https://another.example.test", "", http.StatusForbidden},
		{csrfWire, original.Origin, "forbidden-request-key", http.StatusBadRequest},
	} {
		w := send(h, row.csrf, row.origin, row.retry)
		var fields map[string]string
		jsonFailure := json.Unmarshal(w.Body.Bytes(), &fields) == nil && len(fields) == 1 && fields["error"] != ""
		if w.Code != row.want || (!jsonFailure && w.Body.String() != "identity.http.origin_denied\n") {
			t.Fatal("denied cancellation returned unexpected output", w.Code)
		}
	}
	before := atomicCount()
	response := send(h, csrfWire, original.Origin, "")
	var result identity.PrivacyExportCancelResult
	var fields map[string]json.RawMessage
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil ||
		json.Unmarshal(response.Body.Bytes(), &fields) != nil || len(fields) != 3 || fields["erasureOperation"] == nil || result.Validate() != nil {
		t.Fatal("browser cancellation did not acknowledge a redacted primary outcome", response.Code)
	}
	if delta := atomicCount() - before; delta != 2 {
		t.Fatal("cancellation did not charge exactly one shared IP and subject debit", delta)
	}
	return result
}
