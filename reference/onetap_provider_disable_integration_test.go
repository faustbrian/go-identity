//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresOneTapProviderEpochHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oneTapAssertion: true, oneTapProviderEpoch: &referenceOneTapProviderEpochFixture{}}, true)
}

type referenceOneTapProviderEpochFixture struct {
	operator *oauthpg.ProviderAuthorityOperator
	key      oauthpg.ProviderAuthorityKey
}

func (f *referenceOneTapProviderEpochFixture) configure(t *testing.T, c *reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	authority, err := oauthpg.NewProviderAuthority(deps.PostgreSQL, c.OneTap.Start.Schema, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f.key = oauthpg.ProviderAuthorityKey{TenantID: c.OneTap.Start.TenantID, ProviderID: c.OneTap.Start.Provider.ID()}
	f.operator, err = oauthpg.NewProviderAuthorityOperator(authority, c.OneTap.Start.Issuance.ActorID)
	if err != nil {
		t.Fatal(err)
	}
	c.OneTap.Start.ProviderAuthority, err = oauthpg.NewOneTapProviderAuthority(authority, f.key, 11)
	if err != nil {
		t.Fatal(err)
	}
}

// This external provider-primary history is installed after the graph's OAuth
// schema and before serving, using its public migration/operator owners.
func (f *referenceOneTapProviderEpochFixture) initialize(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	history, err := (oauthpg.ProviderAuthorityMigrationSource{Schema: c.OneTap.Start.Schema, Version: 90}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := deps.PostgreSQL.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install external provider authority history", err)
		}
	}
	f.change(t, ctx, c, 0, 11, true)
}

func (f *referenceOneTapProviderEpochFixture) change(t *testing.T, ctx context.Context, c reference.StoreConfiguration, before, after uint64, enabled bool) {
	t.Helper()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.operator.Apply(ctx, oauthpg.ProviderAuthorityChange{Key: f.key, ExpectedVersion: before, Next: oauthpg.ProviderAuthorityState{Version: after, ProfileVersion: c.OneTap.Start.Provider.Profile().Version, Enabled: enabled}, CommandID: command})
	if err != nil {
		t.Fatal("advance original provider connection", err)
	}
}

func (f *referenceOneTapProviderEpochFixture) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, baseClient *http.Client, endpoint, origin string, signing *rsa.PrivateKey) {
	t.Helper()
	// The unchanged real TLS journey proves current-epoch Start/callback,
	// shared authenticated session/get/logout and original callback replay.
	proveReferenceOneTapPopupTLS(t, ctx, c, deps, baseClient, endpoint, origin, signing)
	client := *baseClient
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	call := func(path string, body any, key string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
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
			t.Fatal("epoch response lost bounded no-store delivery")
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
		t.Fatal("epoch witness did not acquire its original browser", preauth.StatusCode)
	}
	startBody := map[string]any{"button": map[string]string{"type": "standard", "theme": "outline", "size": "large"}}
	started, payload := call("/v1/oauth/onetap-start", startBody, "reference-onetap-epoch-pending", []*http.Cookie{device})
	var flow referenceOneTapPopupStart
	if started.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || len(started.Cookies()) != 1 {
		t.Fatal("current provider epoch did not issue pending flow", started.StatusCode)
	}
	original := started.Cookies()[0]
	csrf := &http.Cookie{Name: "g_csrf_token", Value: "reference-neutral-epoch-csrf", Path: "/", Secure: true}
	body := map[string]string{"flowId": flow.FlowID, "credential": referenceOneTapCredentialForIssuer(t, signing, flow, c.OneTap.Start.Provider.Profile().Issuer), "g_csrf_token": csrf.Value, "client_id": flow.ClientID}
	sessionCount := func() int {
		t.Helper()
		var count int
		query := `SELECT count(*) FROM ` + c.Session.Native.Execution.Repository.Schema + `.session_issuances WHERE tenant_id=$1 AND purpose='identity.oauth.onetap-callback'`
		if err := deps.PostgreSQL.Raw().QueryRow(ctx, query, f.key.TenantID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	before := sessionCount()
	if before != 1 {
		t.Fatal("current-epoch journey did not issue exactly one session", before)
	}
	deny := func(path string, input any, key string, cookies []*http.Cookie) {
		t.Helper()
		response, payload := call(path, input, key, cookies)
		if response.StatusCode != http.StatusForbidden || len(response.Cookies()) != 0 || response.Header.Get("Location") != "" || response.Header.Get("X-CSRF-Token") != "" || bytes.Contains(payload, []byte(body["credential"])) || bytes.Contains(payload, []byte(original.Value)) {
			t.Fatal("disabled or stale epoch did not fail closed", path, response.StatusCode)
		}
	}
	f.change(t, ctx, c, 11, 12, false)
	deny("/v1/oauth/onetap-callback", body, "", []*http.Cookie{device, original, csrf})
	deny("/v1/oauth/onetap-start", startBody, "reference-onetap-disabled-start", []*http.Cookie{device})
	f.change(t, ctx, c, 12, 13, true)
	deny("/v1/oauth/onetap-callback", body, "", []*http.Cookie{device, original, csrf})
	deny("/v1/oauth/onetap-start", startBody, "reference-onetap-stale-start", []*http.Cookie{device})
	if after := sessionCount(); after != before {
		t.Fatal("epoch denial created session effects", before, after)
	}
}
