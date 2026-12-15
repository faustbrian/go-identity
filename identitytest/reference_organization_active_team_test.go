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

// TestReferenceOrganizationActiveTeamLoopback is also copied unchanged into a
// clean consumer module that requires the published identitytest revision. The
// parent owns genuine signin and native organization/team setup. This child
// receives their original custody privately, and never signs in or fabricates
// an authentication response, session, organization or team.
func TestReferenceOrganizationActiveTeamLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_ACTIVE_TEAM_STDIN") != "1" {
		t.Skip("no isolated Reference active-team browser fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, SigninSetCookie, CSRF string
		SessionID, TenantID, UserID                string
		FirstTeamID, SecondTeamID                  string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.SigninSetCookie == "" || len(fixture.SigninSetCookie) > 9216 || fixture.SessionID == "" || fixture.TenantID == "" || fixture.UserID == "" ||
		fixture.FirstTeamID == fixture.SecondTeamID {
		t.Fatal("invalid private native active-team fixture")
	}
	origin, err := url.Parse(fixture.Origin)
	if err != nil || len(fixture.Origin) > 256 || origin.Scheme != "https" || origin.User != nil || origin.Hostname() != "127.0.0.1" ||
		origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" {
		t.Fatal("invalid active-team loopback origin")
	}
	port, err := strconv.Atoi(origin.Port())
	if err != nil || port < 1 || port > 65535 || origin.Host != "127.0.0.1:"+strconv.Itoa(port) || origin.String() != fixture.Origin {
		t.Fatal("noncanonical active-team loopback origin")
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid native active-team loopback trust")
	}
	original, err := http.ParseSetCookie(fixture.SigninSetCookie)
	if err != nil || original.Name == "" || !original.Secure || !original.HttpOnly || original.Path != "/" || original.Domain != "" || original.MaxAge < 0 {
		t.Fatal("invalid original native active-team browser cookie")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original native active-team session credential")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original native active-team synchronizer")
	}
	first, err := identitytest.NewOrganizationActiveTeamSelection(fixture.FirstTeamID)
	if err != nil {
		t.Fatal("invalid native first team")
	}
	second, err := identitytest.NewOrganizationActiveTeamSelection(fixture.SecondTeamID)
	if err != nil {
		t.Fatal("invalid native second team")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated original active-team browser")
	}
	jar.SetCookies(origin, []*http.Cookie{original})
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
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
			!response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.Request == nil || response.Request.URL == nil ||
			response.Request.URL.String() != origin.String()+path || response.Header.Get("Content-Type") != "application/json" ||
			response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatal("native active-team consumer lost verified HTTPS response or original browser custody")
		}
		cookies := response.Request.Cookies()
		if len(cookies) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value ||
			response.Request.Header.Get("Authorization") != "" || response.Request.Header.Get("X-API-Key") != "" {
			t.Fatal("native active-team consumer substituted the genuine original browser session")
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 8193))
		if err != nil || len(body) > 8192 {
			t.Fatal("native active-team consumer did not retain a bounded readable response")
		}
		for _, secret := range []string{original.Value, fixture.CSRF, response.Request.Header.Get("Idempotency-Key")} {
			if secret != "" && bytes.Contains(body, []byte(secret)) {
				t.Fatal("native active-team response disclosed original custody or key")
			}
		}
		return body
	}
	readOriginalSession := func() string {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("cannot observe genuine original active-team session")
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
			t.Fatal("published consumer did not authenticate the genuinely signed original session")
		}
		version := response.Header.Get("X-Session-Version")
		if n, err := strconv.ParseUint(version, 10, 64); err != nil || n == 0 || version != strconv.FormatUint(n, 10) {
			t.Fatal("native original session has no canonical current version")
		}
		return version
	}
	beforeVersion := readOriginalSession()
	call := func(request identitytest.OrganizationActiveTeamSetRequest, want string) {
		t.Helper()
		response, callErr := identitytest.IdentitytestOrganizationActiveTeamSet(t, ctx, request)
		body := read(response, callErr, "/v1/organization/team/active-set")
		defer clear(body)
		sent := response.Request
		if sent.Method != http.MethodPost || sent.GetBody != nil || sent.Header.Get("Origin") != fixture.Origin ||
			sent.Header.Get("X-CSRF-Token") != fixture.CSRF || sent.Header.Get("Idempotency-Key") != request.RequestKey || sent.Header.Get("Content-Type") != "application/json" {
			t.Fatal("published active-team helper changed original request custody or enabled implicit retry")
		}
		var fields map[string]json.RawMessage
		var selected *string
		if json.Unmarshal(body, &fields) != nil || len(fields) != 1 || fields["teamID"] == nil || json.Unmarshal(fields["teamID"], &selected) != nil ||
			want == "" && selected != nil || want != "" && (selected == nil || *selected != want) {
			t.Fatal("published active-team helper did not retain the native current team or explicit absence")
		}
		if selected != nil {
			if _, err := identity.ParseSubjectID(*selected); err != nil {
				t.Fatal("native selected team is not canonical")
			}
		}
	}
	originalRequest := identitytest.OrganizationActiveTeamSetRequest{
		Client: client, Origin: fixture.Origin, CSRF: fixture.CSRF,
		RequestKey: "m39-consumer-active-team-select", Selection: first,
	}
	call(originalRequest, fixture.FirstTeamID)
	switchRequest := originalRequest
	switchRequest.RequestKey, switchRequest.Selection = "m39-consumer-active-team-switch", second
	call(switchRequest, fixture.SecondTeamID)
	// An exact retry retains the first request, but the native owner reports the
	// current second-team preference without executing the original write again.
	call(originalRequest, fixture.SecondTeamID)
	clearRequest := originalRequest
	clearRequest.RequestKey, clearRequest.Selection = "m39-consumer-active-team-clear", identitytest.ClearOrganizationActiveTeamSelection()
	call(clearRequest, "")
	current := client.Jar.Cookies(origin)
	if readOriginalSession() != beforeVersion || client.Jar != jar || len(current) != 1 || current[0].Name != original.Name || current[0].Value != original.Value {
		t.Fatal("active-team dialog renewed the original session or replaced its browser custody")
	}
	t.Log("identitytest original-browser active team verified")
}
