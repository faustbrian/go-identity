package sessionhttp_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func TestPrivacyDownloadBrowserIssueGuardsOriginalCookie(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	csrf, _ := session.NewCSRFToken()
	csrfWire, _ := csrf.Reveal()
	job, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	backend := &transferDebit{}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: backend, Namespace: "privacy-export-http", Key: [32]byte{1},
		Now: f.config.Now, MaximumDuration: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	var calls int
	ops, err := sessionhttp.NewPrivacyDownloadOperations(sessionhttp.PrivacyDownloadConfig{
		Network: f.config.Network, Origin: "https://tenant.example", Audience: "identity-service",
		Cookie: f.config.Cookie, Rate: rate, Now: f.config.Now, MaximumDuration: time.Second,
		Issue: func(ctx context.Context, in sessionhttp.PrivacyDownloadIssueInput, admit sessionhttp.PrivacyDownloadAdmit) (sessionhttp.PrivacyDownloadIssueResult, error) {
			calls++
			if _, ok := ctx.Deadline(); !ok || string(in.JobID) != string(job) || in.ExpectedVersion != 7 || in.Source.TenantID != "tenant-a" || in.Source.Credential.Kind() != session.CredentialCookie || in.Origin != "https://tenant.example" {
				t.Error("issue did not receive bounded original browser custody")
			}
			if err := admit(ctx, in.Source.TenantID, "user-a", "", 0); err != nil {
				return sessionhttp.PrivacyDownloadIssueResult{}, err
			}
			return sessionhttp.PrivacyDownloadIssueResult{}, identity.ForbiddenError{}
		},
		Download: func(context.Context, sessionhttp.PrivacyDownloadInput, sessionhttp.PrivacyDownloadAdmit) (sessionhttp.PrivacyDownloadResult, error) {
			t.Error("issue request reached the download owner")
			return sessionhttp.PrivacyDownloadResult{}, identity.UnavailableError{}
		},
	})
	if err != nil || len(ops) != 2 {
		t.Fatal("both privacy download operations must be explicitly selectable", err)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity", Operations: ops})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "Privacy downloads", Version: "1"}}, selected, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/privacy-export/download-capability-issue"
	for _, tc := range []struct {
		name, origin, proof, key, audience string
		status                             int
	}{
		{"verified ingress delegates", "https://tenant.example", csrfWire, "", "identity-service", 403},
		{"rejects other origin", "https://other.example", csrfWire, "", "identity-service", 403},
		{"requires stored synchronizer input", "https://tenant.example", "", "", "identity-service", 403},
		{"forbids idempotency key", "https://tenant.example", csrfWire, "retry", "identity-service", 400},
		{"rejects other audience", "https://tenant.example", csrfWire, "", "other-service", 400},
		{"rejects case-alternate field names", "https://tenant.example", csrfWire, "", "identity-service", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"jobID":%q,"expectedVersion":7,"audience":%q}`, job, tc.audience)
			if tc.name == "rejects case-alternate field names" {
				body = strings.Replace(body, `"jobID"`, `"JobID"`, 1)
			}
			r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.8:1234", &tls.ConnectionState{}
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Content-Type", "application/json")
			if tc.proof != "" {
				r.Header.Set("X-CSRF-Token", tc.proof)
			}
			if tc.key != "" {
				r.Header.Set("Idempotency-Key", tc.key)
			}
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: f.wire})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), `"capability"`) {
				t.Fatal("wrong admission result or response custody", w.Code)
			}
		})
	}
	if calls != 1 || backend.calls != 2 {
		t.Fatal("expected one admitted owner call with shared IP and subject debits", calls, backend.calls)
	}
}
