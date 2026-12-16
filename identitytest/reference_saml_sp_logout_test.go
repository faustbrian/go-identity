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
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceSAMLSPLogoutStartLoopback originates the first successful SP
// logout START using the published helper and the parent's genuine browser.
// Native signed Redirect/IdP response, settlement and original-session checks
// remain in the parent. Response data returns only through private pipe FD 3.
func TestReferenceSAMLSPLogoutStartLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SAML_SP_LOGOUT_START_STDIN") != "1" {
		t.Skip("no isolated Reference SP Redirect logout fixture supplied")
	}
	resultPipe := os.NewFile(3, "private-saml-sp-logout-result")
	if resultPipe == nil {
		t.Fatal("missing private SP logout response pipe")
	}
	defer resultPipe.Close()
	info, err := resultPipe.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatal("SP logout result requires the private inherited pipe")
	}
	var fixture struct {
		Origin, Certificate, ProviderID, FinalRedirect, CSRF, RequestKey string
		TenantID, UserID, SessionID                                      string
		Cookies                                                          []struct{ Name, Value string }
	}
	const inputLimit = 32768
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > inputLimit || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.ProviderID == "" || fixture.SessionID == "" || len(fixture.Cookies) != 2 {
		t.Fatal("invalid private original-browser SP logout fixture")
	}
	if _, err := identity.NewIdempotencyKey([]byte(fixture.RequestKey)); err != nil {
		t.Fatal("invalid original SP logout request key")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original SP logout synchronizer")
	}
	origin, err := url.Parse(fixture.Origin)
	if err != nil || len(fixture.Origin) > 256 || origin.Scheme != "https" || origin.User != nil || origin.Hostname() != "127.0.0.1" ||
		origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" {
		t.Fatal("invalid original SP logout loopback origin")
	}
	port, err := strconv.Atoi(origin.Port())
	if err != nil || port < 1 || port > 65535 || origin.Host != "127.0.0.1:"+strconv.Itoa(port) || origin.String() != fixture.Origin {
		t.Fatal("noncanonical original SP logout loopback origin")
	}
	trust := x509.NewCertPool()
	if len(fixture.Certificate) > 8192 || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid original SP logout listener trust")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13}, Protocols: protocols,
		DisableKeepAlives: true, MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second, MaxResponseHeaderBytes: 32768,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cookies := make([]*http.Cookie, 0, 2)
	seen := make(map[string]bool, 2)
	var sessionName string
	for _, original := range fixture.Cookies {
		cookie := &http.Cookie{Name: original.Name, Value: original.Value, Path: "/", Secure: true, SameSite: http.SameSiteLaxMode}
		if seen[cookie.Name] || cookie.Valid() != nil || len(cookie.Value) == 0 || len(cookie.Value) > 8192 {
			t.Fatal("invalid original SP logout browser pair")
		}
		seen[cookie.Name] = true
		if cookie.Name == "__Host-identity_csrf" {
			if cookie.Value != fixture.CSRF {
				t.Fatal("original SP logout cookie and synchronizer differ")
			}
		} else {
			if sessionName != "" || !strings.HasPrefix(cookie.Name, "__Host-") {
				t.Fatal("invalid original SP logout session cookie")
			}
			if _, err := session.ParseToken(cookie.Value); err != nil {
				t.Fatal("invalid original SP logout session credential")
			}
			sessionName, cookie.HttpOnly = cookie.Name, true
		}
		cookies = append(cookies, cookie)
	}
	if sessionName == "" || !seen["__Host-identity_csrf"] {
		t.Fatal("missing original SP logout browser cookie")
	}

	// An authenticated public read establishes the original browser's authority;
	// copying its request values into this private jar cannot create authority.
	observe, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.Origin+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot observe original SP logout browser")
	}
	for _, cookie := range cookies {
		observe.AddCookie(cookie)
	}
	observed, err := client.Do(observe)
	if err != nil || observed == nil || observed.Body == nil {
		t.Fatal("original SP logout browser observation failed")
	}
	defer observed.Body.Close()
	observedBody, readErr := io.ReadAll(io.LimitReader(observed.Body, 32769))
	defer clear(observedBody)
	var current struct {
		Authenticated bool
		Principal     *struct{ TenantID, UserID string }
		Session       *struct{ ID string }
	}
	if readErr != nil || len(observedBody) > 32768 || json.Unmarshal(observedBody, &current) != nil || observed.StatusCode != http.StatusOK ||
		observed.TLS == nil || len(observed.TLS.VerifiedChains) == 0 || !current.Authenticated || current.Principal == nil || current.Session == nil ||
		current.Principal.TenantID != fixture.TenantID || current.Principal.UserID != fixture.UserID || current.Session.ID != fixture.SessionID ||
		len(observed.Header.Values("Set-Cookie")) != 0 || len(observed.Header.Values("Location")) != 0 {
		t.Fatal("SP logout did not authenticate the exact original native session")
	}
	_ = observed.Body.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot retain original SP logout browser pair")
	}
	jar.SetCookies(origin, cookies)
	before := jar.Cookies(origin)
	browser := &http.Client{Jar: jar}
	response, err := identitytest.IdentitytestSAMLSPLogoutStart(t, ctx, identitytest.SAMLSPLogoutStartRequest{
		Client: client, Origin: fixture.Origin, ReferenceOrigin: fixture.Origin, Browser: browser,
		ProviderID: fixture.ProviderID, FinalRedirect: fixture.FinalRedirect, CSRF: fixture.CSRF, RequestKey: fixture.RequestKey,
	})
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("published SP logout START did not return native HTTPS")
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 32769))
	defer clear(body)
	request := response.Request
	if readErr != nil || len(body) > 32768 || !json.Valid(body) || response.StatusCode != http.StatusSeeOther || response.TLS == nil ||
		!response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 || request == nil || request.URL == nil ||
		request.URL.String() != fixture.Origin+"/saml2/"+fixture.ProviderID+"/logout" || request.Method != http.MethodPost || request.GetBody != nil ||
		request.Header.Get("Origin") != fixture.Origin || request.Header.Get("X-CSRF-Token") != fixture.CSRF || request.Header.Get("Idempotency-Key") != fixture.RequestKey ||
		request.Header.Get("Content-Type") != "application/json" || len(request.Header.Values("Authorization")) != 0 ||
		len(request.Cookies()) != 2 || !reflect.DeepEqual(before, jar.Cookies(origin)) {
		t.Fatal("published SP logout START changed original browser, request or native response")
	}
	for _, sent := range request.Cookies() {
		matched := false
		for _, original := range cookies {
			matched = matched || sent.Name == original.Name && sent.Value == original.Value
		}
		if !matched {
			t.Fatal("published SP logout START replaced an original cookie")
		}
	}
	// Retain the incumbent's exact header assertions, including absent CORS
	// fields and every original deletion line, without exporting other headers.
	headers := make(http.Header)
	var headerBytes int
	for _, name := range []string{"Content-Type", "Cache-Control", "Location", "Set-Cookie", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"} {
		values := response.Header.Values(name)
		if len(values) > 32 {
			t.Fatal("native SP logout headers exceed private transfer bound")
		}
		for _, value := range values {
			headerBytes += len(value)
		}
		if headerBytes > 32768 {
			t.Fatal("native SP logout headers exceed private transfer bound")
		}
		if values != nil {
			headers[name] = append([]string(nil), values...)
		}
	}
	// Only the original HTTP response data crosses this private descriptor.
	// In particular no request, TLS state or reconstructed response is serialized.
	result, err := json.Marshal(struct {
		StatusCode int
		Header     http.Header
		Body       []byte
	}{response.StatusCode, headers, body})
	defer clear(result)
	if err != nil || len(result) > 131072 {
		t.Fatal("native SP logout response exceeds private transfer bound")
	}
	if _, err := resultPipe.Write(result); err != nil || resultPipe.Close() != nil {
		t.Fatal("private original SP logout response delivery failed")
	}
	t.Log("identitytest first original-browser SP logout START verified")
}
