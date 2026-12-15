package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// The same source runs in a clean consumer requiring the published toolkit.
// Reference owns real signup, signin and SCIM provisioning. The two private
// phases bracket a later native User, so replay must retain the first result
// instead of silently classifying the changed directory again.
func TestReferenceSCIMManagedConnectionReconcileLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SCIM_MANAGED_CONNECTION_RECONCILE_STDIN") != "1" {
		t.Skip("no isolated Reference SCIM connection dry-run fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, SigninSetCookie, CSRF string
		SessionID, TenantID, UserID                string
		OrganizationID, ProviderID, ConnectionID   string
		RequestKey, Phase                          string
		ExpectedResponse                           []byte
	}
	const inputLimit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > inputLimit || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.SigninSetCookie == "" || len(fixture.SigninSetCookie) > 9216 || fixture.SessionID == "" || fixture.ProviderID == "" ||
		fixture.Phase != "original" && fixture.Phase != "replay" ||
		fixture.Phase == "original" && len(fixture.ExpectedResponse) != 0 ||
		fixture.Phase == "replay" && (len(fixture.ExpectedResponse) == 0 || len(fixture.ExpectedResponse) > 4096 || !json.Valid(fixture.ExpectedResponse)) {
		t.Fatal("invalid private native SCIM connection dry-run fixture")
	}
	defer clear(fixture.ExpectedResponse)
	for _, selected := range []string{fixture.TenantID, fixture.UserID, fixture.OrganizationID, fixture.ConnectionID} {
		if _, err := identity.ParseSubjectID(selected); err != nil {
			t.Fatal("invalid original native SCIM dry-run scope")
		}
	}
	if _, err := identity.NewIdempotencyKey([]byte(fixture.RequestKey)); err != nil {
		t.Fatal("invalid original native SCIM dry-run key")
	}
	origin, err := url.Parse(fixture.Origin)
	if err != nil || len(fixture.Origin) > 256 || origin.Scheme != "https" || origin.User != nil || origin.Hostname() != "127.0.0.1" ||
		origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" {
		t.Fatal("invalid SCIM dry-run loopback origin")
	}
	port, err := strconv.Atoi(origin.Port())
	if err != nil || port < 1 || port > 65535 || origin.Host != "127.0.0.1:"+strconv.Itoa(port) || origin.String() != fixture.Origin {
		t.Fatal("noncanonical SCIM dry-run loopback origin")
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid native SCIM dry-run loopback trust")
	}
	original, err := http.ParseSetCookie(fixture.SigninSetCookie)
	if err != nil || original.Name == "" || !original.Secure || !original.HttpOnly || original.Path != "/" || original.Domain != "" || original.MaxAge < 0 {
		t.Fatal("invalid original native SCIM dry-run browser cookie")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original native SCIM dry-run session credential")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original native SCIM dry-run synchronizer")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated original SCIM dry-run browser")
	}
	jar.SetCookies(origin, []*http.Cookie{original})
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		Protocols:       protocols, DisableKeepAlives: true,
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	read := func(response *http.Response, callErr error, path string) []byte {
		t.Helper()
		if response != nil && response.Body != nil {
			defer response.Body.Close()
		}
		if callErr != nil || response == nil || response.Body == nil || response.StatusCode != http.StatusOK || response.TLS == nil ||
			!response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != origin.String()+path ||
			response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 ||
			len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Location")) != 0 {
			t.Fatal("SCIM dry-run consumer lost verified native HTTPS response or browser custody")
		}
		request := response.Request
		cookies := request.Cookies()
		if request.Host != origin.Host || request.GetBody != nil || len(cookies) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value ||
			len(request.Header.Values("Authorization")) != 0 || len(request.Header.Values("X-API-Key")) != 0 {
			t.Fatal("SCIM dry-run consumer substituted original browser authority or enabled implicit replay")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, inputLimit+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > inputLimit || !json.Valid(body) {
			clear(body)
			t.Fatal("SCIM dry-run consumer lost bounded readable native JSON")
		}
		for _, secret := range []string{original.Value, fixture.CSRF, fixture.RequestKey} {
			if bytes.Contains(body, []byte(secret)) {
				clear(body)
				t.Fatal("SCIM dry-run response disclosed original custody or key")
			}
		}
		return body
	}
	readOriginalSession := func() string {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("cannot observe genuine original SCIM dry-run session")
		}
		response, callErr := client.Do(request)
		body := read(response, callErr, "/v1/session/get")
		defer clear(body)
		var observed struct {
			Authenticated bool `json:"authenticated"`
			Principal     *struct {
				TenantID string `json:"tenantID"`
				UserID   string `json:"userID"`
			} `json:"principal"`
			Session *struct {
				ID string `json:"id"`
			} `json:"session"`
		}
		if json.Unmarshal(body, &observed) != nil || !observed.Authenticated || observed.Session == nil || observed.Session.ID != fixture.SessionID ||
			observed.Principal == nil || observed.Principal.TenantID != fixture.TenantID || observed.Principal.UserID != fixture.UserID {
			t.Fatal("published consumer did not authenticate the genuinely signed original SCIM administrator session")
		}
		version := response.Header.Get("X-Session-Version")
		if n, err := strconv.ParseUint(version, 10, 64); err != nil || n == 0 || version != strconv.FormatUint(n, 10) {
			t.Fatal("native original SCIM administrator session has no canonical version")
		}
		return version
	}
	beforeVersion := readOriginalSession()
	request := identitytest.SCIMManagedConnectionReconcileRequest{
		Client: client, Origin: fixture.Origin, CSRF: fixture.CSRF,
		RequestKey: fixture.RequestKey, ConnectionID: fixture.ConnectionID, ExpectedVersion: 1, Limit: 128,
	}
	var firstResponse []byte
	defer func() { clear(firstResponse) }()
	for range 2 {
		response, callErr := identitytest.IdentitytestSCIMManagedConnectionReconcile(t, ctx, request)
		body := read(response, callErr, "/v1/scim/connection-reconcile")
		sent := response.Request
		if sent.Method != http.MethodPost || sent.ContentLength <= 0 || sent.Header.Get("Origin") != fixture.Origin ||
			sent.Header.Get("X-CSRF-Token") != fixture.CSRF || sent.Header.Get("Idempotency-Key") != fixture.RequestKey || sent.Header.Get("Content-Type") != "application/json" {
			clear(body)
			t.Fatal("published SCIM dry-run helper changed original request custody")
		}
		var document map[string]json.RawMessage
		var result struct {
			TenantID, OrganizationID, ProviderID, ConnectionID string
			ConnectionVersion                                  uint64
			Mode                                               string
			Examined                                           uint32
			Counts                                             map[string]uint32
			NextCursor, ReconciliationCursor                   string
		}
		if json.Unmarshal(body, &document) != nil || len(document) != 1 || json.Unmarshal(document["result"], &result) != nil ||
			result.TenantID != fixture.TenantID || result.OrganizationID != fixture.OrganizationID || result.ProviderID != fixture.ProviderID ||
			result.ConnectionID != fixture.ConnectionID || result.ConnectionVersion != 1 || result.Mode != "dry-run" || result.Examined != 1 ||
			len(result.Counts) != 5 || result.Counts["create"] != 0 || result.Counts["update"] != 0 || result.Counts["suspend"] != 0 ||
			result.Counts["remove"] != 0 || result.Counts["conflict"] != 1 || result.NextCursor == "" || len(result.NextCursor) > 512 || result.ReconciliationCursor != "" {
			clear(body)
			t.Fatal("published SCIM dry-run helper lost original one-User classification, scope or native continuation")
		}
		for _, name := range []string{"create", "update", "suspend", "remove", "conflict"} {
			if _, present := result.Counts[name]; !present {
				clear(body)
				t.Fatal("native SCIM dry-run omitted a required classification count")
			}
		}
		if fixture.Phase == "replay" && !bytes.Equal(body, fixture.ExpectedResponse) {
			clear(body)
			t.Fatal("exact SCIM dry-run retry reclassified the later directory or changed retained original bytes")
		}
		if firstResponse == nil {
			firstResponse = bytes.Clone(body)
		} else if !bytes.Equal(body, firstResponse) {
			clear(body)
			t.Fatal("explicit SCIM dry-run retry changed its original native result bytes")
		}
		clear(body)
	}
	current := client.Jar.Cookies(origin)
	if readOriginalSession() != beforeVersion || client.Jar != jar || len(current) != 1 || current[0].Name != original.Name || current[0].Value != original.Value {
		t.Fatal("SCIM dry-run dialog renewed the original session or replaced browser custody")
	}
	t.Log("identitytest original-browser SCIM connection dry-run verified")
}
