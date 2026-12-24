package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

// This unchanged source also runs in a clean module requiring the published
// toolkit. Reference owns genuine signup, password/TOTP completion, the target,
// independent approval and the sole native graph. Its two private phases let
// the parent retain its existing native active-use and terminal-state checks.
// Original credentials and observed child cookies travel only over private
// process stdio, never credential files or visible test logs.
func TestReferenceImpersonationStartStopLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_IMPERSONATION_START_STOP_STDIN") != "1" {
		t.Skip("no isolated Reference approved-grant browser fixture supplied")
	}
	var fixture struct {
		Phase, Origin, Certificate, SigninSetCookie, CSRF string
		SessionID, SessionVersion, TenantID, ActorID      string
		GrantID, TargetID, RequestKey                     string
		ChildSetCookies                                   []string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 24577))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 24576 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.SigninSetCookie == "" || len(fixture.SigninSetCookie) > 9216 || fixture.SessionID == "" || fixture.TenantID == "" || fixture.ActorID == "" || fixture.TargetID == "" || fixture.ActorID == fixture.TargetID ||
		fixture.Phase != "start" && fixture.Phase != "stop" || fixture.Phase == "start" && len(fixture.ChildSetCookies) != 0 || fixture.Phase == "stop" && (len(fixture.ChildSetCookies) != 2 || fixture.RequestKey != "") {
		t.Fatal("invalid private native approved-grant fixture")
	}
	if _, err := identity.ParseCommandID(fixture.GrantID); err != nil {
		t.Fatal("invalid existing approved grant identity")
	}
	if fixture.Phase == "start" {
		if _, err := identity.NewIdempotencyKey([]byte(fixture.RequestKey)); err != nil {
			t.Fatal("invalid original approved-grant request key")
		}
	}
	if version, err := strconv.ParseUint(fixture.SessionVersion, 10, 64); err != nil || version == 0 || strconv.FormatUint(version, 10) != fixture.SessionVersion {
		t.Fatal("invalid original native parent session version")
	}
	origin, err := url.Parse(fixture.Origin)
	if err != nil || len(fixture.Origin) > 256 || origin.Scheme != "https" || origin.User != nil || origin.Hostname() != "127.0.0.1" || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" {
		t.Fatal("invalid approved-grant loopback origin")
	}
	port, err := strconv.Atoi(origin.Port())
	if err != nil || port < 1 || port > 65535 || origin.Host != "127.0.0.1:"+strconv.Itoa(port) || origin.String() != fixture.Origin {
		t.Fatal("noncanonical approved-grant loopback origin")
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid native approved-grant loopback trust")
	}
	original, err := http.ParseSetCookie(fixture.SigninSetCookie)
	if err != nil || original.Name == "" || original.Name == "__Host-identity_impersonation" || original.Name == "__Host-identity_impersonation_csrf" || !original.Secure || !original.HttpOnly || original.Path != "/" || original.Domain != "" || original.MaxAge < 0 {
		t.Fatal("invalid original native parent browser cookie")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original native parent session credential")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original native synchronizer")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated native parent-child browser")
	}
	jar.SetCookies(origin, []*http.Cookie{original})
	childCookies := make(map[string]*http.Cookie, 2)
	for _, header := range fixture.ChildSetCookies {
		cookie := referenceImpersonationChildCookie(t, header, false)
		if childCookies[cookie.Name] != nil || cookie.Value == original.Value {
			t.Fatal("original child cookie pair lost separate native custody")
		}
		childCookies[cookie.Name] = cookie
		jar.SetCookies(origin, []*http.Cookie{cookie})
	}
	if fixture.Phase == "stop" && (childCookies["__Host-identity_impersonation_csrf"] == nil || childCookies["__Host-identity_impersonation_csrf"].Value != fixture.CSRF) {
		t.Fatal("Stop did not retain the original child synchronizer")
	}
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
		if callErr != nil || response == nil || response.Body == nil || response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 ||
			response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != fixture.Origin+path || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Location")) != 0 {
			t.Fatal("published consumer lost the original verified native HTTPS response")
		}
		request := response.Request
		if request.GetBody != nil || request.Header.Get("Authorization") != "" || request.Header.Get("X-API-Key") != "" || request.Header.Get("X-Tenant-ID") != "" || request.Header.Get("X-Actor-ID") != "" {
			t.Fatal("published consumer introduced alternate authority or implicit replay")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 16384 || !json.Valid(body) {
			clear(body)
			t.Fatal("published consumer lost the bounded original native JSON body")
		}
		for _, secret := range []string{original.Value, fixture.CSRF, fixture.RequestKey} {
			if secret != "" && bytes.Contains(body, []byte(secret)) {
				clear(body)
				t.Fatal("native impersonation response disclosed original custody")
			}
		}
		for _, cookie := range childCookies {
			if bytes.Contains(body, []byte(cookie.Value)) {
				clear(body)
				t.Fatal("native impersonation response disclosed child custody")
			}
		}
		return body
	}
	readOriginalSession := func() {
		t.Helper()
		browser := *client
		browser.Jar = nil
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.Origin+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("cannot observe genuine original parent session")
		}
		request.AddCookie(original)
		response, callErr := browser.Do(request)
		body := read(response, callErr, "/v1/session/get")
		defer clear(body)
		var observed struct {
			Authenticated bool
			Principal     *struct{ TenantID, UserID string }
			Session       *struct{ ID string }
		}
		if json.Unmarshal(body, &observed) != nil || !observed.Authenticated || observed.Session == nil || observed.Session.ID != fixture.SessionID || observed.Principal == nil || observed.Principal.TenantID != fixture.TenantID || observed.Principal.UserID != fixture.ActorID || response.Header.Get("X-Session-Version") != fixture.SessionVersion || len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("published consumer changed the genuinely authenticated original parent")
		}
	}
	readOriginalSession()
	var result referenceImpersonationConsumerObservation
	if fixture.Phase == "start" {
		input := identitytest.ImpersonationStartRequest{Client: client, Origin: fixture.Origin, CSRF: fixture.CSRF, GrantID: fixture.GrantID, RequestKey: fixture.RequestKey}
		var originalMetadata referenceImpersonationStartMetadata
		// The original Start and one same-key repeat each spend one of the
		// actor's shared Start attempts. The Reference parent counts both
		// through referenceImpersonationToolkitStartAttempts in
		// reference/impersonation_start_stop_toolkit_integration_test.go; keep
		// them in step.
		for attempt := range 2 {
			response, callErr := identitytest.IdentitytestImpersonationStart(t, ctx, input)
			body := read(response, callErr, "/v1/impersonation/start")
			defer clear(body)
			sent := response.Request
			if sent.Method != http.MethodPost || sent.Header.Get("Origin") != fixture.Origin || sent.Header.Get("X-CSRF-Token") != fixture.CSRF || sent.Header.Get("Idempotency-Key") != fixture.RequestKey || sent.Header.Get("Content-Type") != "application/json" || len(sent.Cookies()) != 1+attempt*2 {
				t.Fatal("published Start changed original parent custody, synchronizer or key")
			}
			var observed referenceImpersonationStartMetadata
			if json.Unmarshal(body, &observed) != nil || !observed.Started || observed.CredentialIssued != (attempt == 0) || observed.CommitOutcome != "committed" || observed.Error != "" || observed.GrantID != fixture.GrantID || observed.ActorID != fixture.ActorID || observed.TargetID != fixture.TargetID || observed.CommandID == observed.GrantID {
				t.Fatal("published Start lost exact committed approved-grant metadata")
			}
			if _, err := identity.ParseCommandID(observed.CommandID); err != nil {
				t.Fatal("native Start did not retain its canonical original command")
			}
			if attempt == 0 {
				if len(response.Header.Values("Set-Cookie")) != 2 {
					t.Fatal("native original Start did not issue exactly one child pair")
				}
				for _, header := range response.Header.Values("Set-Cookie") {
					cookie := referenceImpersonationChildCookie(t, header, false)
					if childCookies[cookie.Name] != nil || cookie.Value == original.Value || cookie.Value == fixture.CSRF {
						t.Fatal("native child pair reused original parent custody")
					}
					childCookies[cookie.Name] = cookie
				}
				originalMetadata = observed
				result = referenceImpersonationObserve(response, body)
			} else {
				originalMetadata.CredentialIssued = false
				if observed != originalMetadata || len(response.Header.Values("Set-Cookie")) != 0 {
					t.Fatal("same-key Start repeat changed original metadata or redelivered child cookies")
				}
			}
		}
		if len(childCookies) != 2 || len(jar.Cookies(origin)) != 3 || childCookies["__Host-identity_impersonation"].Value == childCookies["__Host-identity_impersonation_csrf"].Value {
			t.Fatal("standard browser jar failed to retain separate original parent and child pair")
		}
	} else {
		response, callErr := identitytest.IdentitytestImpersonationStop(t, ctx, identitytest.ImpersonationStopRequest{Client: client, Origin: fixture.Origin, CSRF: fixture.CSRF})
		body := read(response, callErr, "/v1/impersonation/stop")
		defer clear(body)
		sent := response.Request
		if sent.Method != http.MethodPost || sent.Header.Get("Origin") != fixture.Origin || sent.Header.Get("X-CSRF-Token") != fixture.CSRF || len(sent.Header.Values("Idempotency-Key")) != 0 || sent.Header.Get("Content-Type") != "application/json" || len(sent.Cookies()) != 3 {
			t.Fatal("published Stop changed the original child synchronizer or invented a request key")
		}
		var stopped struct {
			Stopped, ParentResumed          bool
			CommitOutcome, CommandID, Error string
		}
		if json.Unmarshal(body, &stopped) != nil || !stopped.Stopped || !stopped.ParentResumed || stopped.CommitOutcome != "committed" || stopped.Error != "" {
			t.Fatal("published Stop lost the original committed native disposition")
		}
		if _, err := identity.ParseCommandID(stopped.CommandID); err != nil {
			t.Fatal("native Stop omitted its canonical original command")
		}
		if len(response.Header.Values("Set-Cookie")) != 2 {
			t.Fatal("native Stop did not delete exactly the two child cookies")
		}
		deleted := make(map[string]bool, 2)
		for _, header := range response.Header.Values("Set-Cookie") {
			cookie := referenceImpersonationChildCookie(t, header, true)
			if childCookies[cookie.Name] == nil || deleted[cookie.Name] {
				t.Fatal("native Stop deleted a different cookie or repeated one child deletion")
			}
			deleted[cookie.Name] = true
		}
		current := jar.Cookies(origin)
		if len(current) != 1 || current[0].Name != original.Name || current[0].Value != original.Value {
			t.Fatal("native Stop changed the original parent or retained the child pair")
		}
		result = referenceImpersonationObserve(response, body)
	}
	if client.Jar != jar {
		t.Fatal("published impersonation helper replaced the original standard browser jar")
	}
	readOriginalSession()
	payload, err := json.Marshal(result)
	defer clear(payload)
	defer clear(result.Body)
	if err != nil || len(payload) > 24576 {
		t.Fatal("native impersonation observation exceeded its private transport bound")
	}
	// This is a private transport relay of the original response, including the
	// one native child-cookie delivery. The conductor never publishes its bytes.
	_, _ = fmt.Fprintln(os.Stdout, "identitytest impersonation native response "+base64.RawStdEncoding.EncodeToString(payload))
}

type referenceImpersonationStartMetadata struct {
	Started, CredentialIssued                                   bool
	CommitOutcome, CommandID, GrantID, ActorID, TargetID, Error string
}

type referenceImpersonationConsumerObservation struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

func referenceImpersonationObserve(response *http.Response, body []byte) referenceImpersonationConsumerObservation {
	headers := make(http.Header, 4)
	for _, name := range []string{"Content-Type", "Cache-Control", "X-Content-Type-Options", "Set-Cookie"} {
		headers[name] = append([]string(nil), response.Header.Values(name)...)
	}
	return referenceImpersonationConsumerObservation{StatusCode: response.StatusCode, Headers: headers, Body: bytes.Clone(body)}
}

func referenceImpersonationChildCookie(t *testing.T, header string, deletion bool) *http.Cookie {
	t.Helper()
	cookie, err := http.ParseSetCookie(header)
	if err != nil || len(header) > 2048 || cookie.Name != "__Host-identity_impersonation" && cookie.Name != "__Host-identity_impersonation_csrf" || cookie.Path != "/" || cookie.Domain != "" || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.HttpOnly != (cookie.Name == "__Host-identity_impersonation") ||
		deletion && (cookie.Value != "" || cookie.MaxAge != -1 || !cookie.Expires.Equal(time.Unix(1, 0).UTC())) || !deletion && (cookie.Value == "" || cookie.MaxAge != 900) {
		t.Fatal("native impersonation child cookie profile changed")
	}
	return cookie
}
