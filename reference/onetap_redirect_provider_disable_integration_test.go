//go:build integration

package reference_test

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/oauth/onetap"
	"github.com/faustbrian/go-identity/reference"
)

// TestReferencePostgresOneTapRedirectProviderDisableDrainHTTP proves the
// provider-disable drain over a redirect-mode One Tap graph: a redirect callback
// commits while the provider is enabled, a committed disable cascade retires
// the open redirect original through the Reference drain, its later callback
// and a new redirect start then fail closed with no session, and a second
// drain finds nothing left to retire.
func TestReferencePostgresOneTapRedirectProviderDisableDrainHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oneTapRedirect: true,
		oneTapProviderEpoch: &referenceOneTapProviderEpochFixture{drain: true, redirect: true}}, true)
}

func (f *referenceOneTapProviderEpochFixture) proveRedirect(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers reference.WorkerSet, baseClient *http.Client, endpoint, origin string, signing *rsa.PrivateKey) {
	t.Helper()
	user, _ := seedEnterpriseAdministrator(t, ctx, deps.PostgreSQL, c)
	seedEnterpriseLinkedAccount(t, ctx, deps.PostgreSQL, user, "google", "https://accounts.google.com")
	execEnterpriseFixture(t, ctx, deps.PostgreSQL, `UPDATE identity.credential_references SET owner='identity/oauth' WHERE tenant_id=$1 AND user_id=$2 AND credential_id='enterprise-fixture-provider'`, otpTenant, string(user))
	client := *baseClient
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	call := func(path string, body any, key string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		var input io.Reader
		media := "application/json"
		if fields, ok := body.(url.Values); ok {
			input, media = strings.NewReader(fields.Encode()), "application/x-www-form-urlencoded"
		} else {
			wire, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			input = strings.NewReader(string(wire))
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, input)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", media)
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("redirect epoch response lost bounded no-store delivery")
		}
		return response, payload
	}
	preauth, _ := call("/v1/session/preauth-issue", map[string]string{"method": "password"}, "", nil)
	var device *http.Cookie
	for _, cookie := range preauth.Cookies() {
		if cookie.Name == "__Host-identity_device" {
			device = cookie
		}
	}
	if preauth.StatusCode != http.StatusOK || device == nil {
		t.Fatal("redirect epoch witness did not acquire its original browser", preauth.StatusCode)
	}
	button := map[string]any{"button": map[string]string{"type": "standard", "theme": "outline", "size": "large"}, "remember": false}
	google := &http.Cookie{Name: "g_csrf_token", Value: "reference-redirect-epoch-double-submit", Path: "/", Secure: true}
	start := func(key string) (url.Values, *http.Cookie) {
		t.Helper()
		response, payload := call("/v1/oauth/onetap-start", button, key, []*http.Cookie{device})
		var flow onetap.BrowserRedirectStartProjection
		if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || len(response.Cookies()) != 1 {
			t.Fatal("current provider epoch did not issue a redirect flow", response.StatusCode)
		}
		credential := referenceOneTapPopupCredential(t, signing, referenceOneTapPopupStart{ClientID: flow.ClientID, Nonce: flow.Nonce})
		return url.Values{"state": {flow.State}, "credential": {credential}, "g_csrf_token": {google.Value}}, response.Cookies()[0]
	}
	sessionCount := func() int {
		t.Helper()
		var count int
		query := `SELECT count(*) FROM ` + c.Session.Native.Execution.Repository.Schema + `.session_issuances WHERE tenant_id=$1 AND purpose='identity.oauth.onetap-callback'`
		if err := deps.PostgreSQL.Raw().QueryRow(ctx, query, f.key.TenantID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	// Control: the same callback shape signs in while the provider is enabled.
	controlBody, controlCookie := start("reference-redirect-epoch-control")
	control, _ := call("/v1/oauth/onetap-callback", controlBody, "", []*http.Cookie{controlCookie, google})
	if control.StatusCode != http.StatusOK || len(control.Cookies()) != 2 {
		t.Fatal("the control redirect callback did not sign in before the disable", control.StatusCode)
	}
	before := sessionCount()
	pendingBody, pendingCookie := start("reference-redirect-epoch-pending")
	deny := func(path string, input any, key string, cookies []*http.Cookie) {
		t.Helper()
		response, payload := call(path, input, key, cookies)
		if response.StatusCode != http.StatusForbidden || len(response.Cookies()) != 0 || response.Header.Get("Location") != "" ||
			strings.Contains(string(payload), pendingBody.Get("credential")) || strings.Contains(string(payload), pendingCookie.Value) {
			t.Fatal("a disabled redirect epoch did not fail closed", path, response.StatusCode)
		}
	}
	f.proveDrain(t, ctx, c, deps, workers, func() {
		deny("/v1/oauth/onetap-callback", pendingBody, "", []*http.Cookie{pendingCookie, google})
		deny("/v1/oauth/onetap-start", button, "reference-redirect-epoch-drained-start", []*http.Cookie{device})
	})
	if after := sessionCount(); after != before {
		t.Fatal("the drained redirect original created session effects", before, after)
	}
}
