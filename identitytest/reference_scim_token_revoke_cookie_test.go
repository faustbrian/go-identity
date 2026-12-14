package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceSCIMManagedTokenRevokeCookieLoopback borrows the native parent's
// original administrator cookie, stored synchronizer and named token selection
// through a private pipe. The native parent independently checks durable token,
// sibling and directory state; this consumer neither discovers nor replaces them.
func TestReferenceSCIMManagedTokenRevokeCookieLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SCIM_MANAGED_TOKEN_REVOKE_COOKIE_STDIN") != "1" {
		t.Skip("no isolated Reference SCIM managed token revoke cookie fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, SigninSetCookie, CookieName string
		CSRF, ConnectionID, TokenID                      string
		SameSite                                         int
		ExpectedVersion                                  uint64
	}
	const inputLimit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > inputLimit || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.SigninSetCookie == "" || len(fixture.SigninSetCookie) > 9216 ||
		fixture.ExpectedVersion == 0 || fixture.ExpectedVersion == ^uint64(0) {
		t.Fatal("invalid private SCIM managed token revoke cookie fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid SCIM managed token revoke cookie loopback trust")
	}
	for _, selected := range []string{fixture.ConnectionID, fixture.TokenID} {
		if _, err := identity.ParseSubjectID(selected); err != nil {
			t.Fatal("invalid original SCIM managed token selection")
		}
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original SCIM managed token synchronizer")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: fixture.CookieName, SameSite: http.SameSite(fixture.SameSite)})
	if err != nil {
		t.Fatal("invalid original SCIM administrator session policy")
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("invalid original SCIM administrator session scope")
	}
	original, err := http.ParseSetCookie(fixture.SigninSetCookie)
	if err != nil || !referenceRefreshCookieScope(original, attributes) {
		t.Fatal("invalid original SCIM administrator cookie")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original SCIM administrator credential")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		Protocols:       protocols, DisableKeepAlives: true,
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	readNative := func(response *http.Response, callErr error, method, path string) []byte {
		t.Helper()
		if response != nil && response.Body != nil {
			defer response.Body.Close()
		}
		if callErr != nil || response == nil || response.Body == nil {
			t.Fatal("SCIM managed token revoke cookie did not return a native HTTPS response")
		}
		request := response.Request
		if response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+path || request.URL.RawPath != "" || request.URL.EscapedPath() != request.URL.Path ||
			request.Method != method || request.Host != origin.Host || request.GetBody != nil || len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 ||
			response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("SCIM managed token revoke cookie changed verified native request or response custody")
		}
		cookies := request.Cookies()
		if len(cookies) != 1 || len(request.Header.Values("Cookie")) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value {
			t.Fatal("SCIM managed token revoke cookie replaced original administrator custody")
		}
		for _, header := range []string{"Authorization", "X-API-Key", "Proxy-Authorization", "Idempotency-Key", "Content-Encoding", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range", "Range", "Forwarded", "X-Forwarded-Host", "X-Forwarded-For"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("SCIM managed token revoke cookie introduced an unselected authority or conditional header")
			}
		}
		for _, header := range []string{"Set-Cookie", "X-CSRF-Token", "Authorization", "Location"} {
			if len(response.Header.Values(header)) != 0 {
				t.Fatal("SCIM managed token revoke cookie returned replacement credentials or a redirect")
			}
		}
		for _, values := range response.Header {
			for _, value := range values {
				if strings.Contains(value, original.Value) || strings.Contains(value, fixture.CSRF) {
					t.Fatal("SCIM managed token revoke cookie disclosed original browser custody in response headers")
				}
			}
		}
		// Match the existing Reference baseline consumer's 16 KiB JSON bound.
		body, readErr := io.ReadAll(io.LimitReader(response.Body, inputLimit+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > inputLimit || !json.Valid(body) ||
			bytes.Contains(body, []byte(original.Value)) || bytes.Contains(body, []byte(fixture.CSRF)) {
			clear(body)
			t.Fatal("SCIM managed token revoke cookie lost bounded native JSON or disclosed original browser custody")
		}
		return body
	}

	probe, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot construct original SCIM administrator session observation")
	}
	probe.AddCookie(original)
	observed, err := client.Do(probe)
	body := readNative(observed, err, http.MethodGet, "/v1/session/get")
	defer clear(body)
	var current struct {
		Authenticated bool `json:"authenticated"`
		Principal     *struct {
			TenantID string `json:"tenantID"`
			UserID   string `json:"userID"`
		} `json:"principal"`
		Session *struct {
			ID string `json:"id"`
		} `json:"session"`
	}
	if json.Unmarshal(body, &current) != nil || !current.Authenticated || current.Principal == nil || current.Session == nil || current.Session.ID == "" ||
		observed.Request.ContentLength != 0 || observed.Request.Body != nil && observed.Request.Body != http.NoBody ||
		len(observed.Request.Header.Values("Origin")) != 0 || len(observed.Request.Header.Values("X-CSRF-Token")) != 0 || len(observed.Request.Header.Values("Content-Type")) != 0 {
		t.Fatal("original SCIM administrator cookie did not establish current native session authority")
	}
	if _, err := identity.ParseIdentifierID(current.Principal.TenantID); err != nil {
		t.Fatal("original SCIM administrator session lacks its native tenant")
	}
	if _, err := identity.ParseIdentifierID(current.Principal.UserID); err != nil {
		t.Fatal("original SCIM administrator session lacks its native principal")
	}
	// The native session read establishes authentication before the original
	// signin response metadata is reconstructed solely for fixture adoption.
	adoption := *observed
	adoption.Header = http.Header{"Set-Cookie": {fixture.SigninSetCookie}}
	signinURL := *origin
	signinURL.Path = "/v1/password/signin"
	adoption.Request = &http.Request{Method: http.MethodPost, URL: &signinURL}
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt original successful SCIM administrator session metadata")
	}
	request := identitytest.SCIMManagedTokenRevokeCookieRequest{
		Client: client, Origin: origin.String(), ReferenceOrigin: origin.String(),
		Session: adopted, CSRF: fixture.CSRF, ConnectionID: fixture.ConnectionID,
		TokenID: fixture.TokenID, ExpectedVersion: fixture.ExpectedVersion,
	}
	const revokePath = "/v1/scim/connection-token-revoke"
	readRevoked := func(response *http.Response, callErr error) {
		t.Helper()
		body := readNative(response, callErr, http.MethodPost, revokePath)
		defer clear(body)
		actual := response.Request
		if !bytes.Equal(body, []byte(`{"propagation":"revoked"}`)) || actual.ContentLength <= 0 ||
			actual.Header.Get("Content-Type") != "application/json" || len(actual.Header.Values("Content-Type")) != 1 ||
			actual.Header.Get("Origin") != origin.String() || len(actual.Header.Values("Origin")) != 1 ||
			actual.Header.Get("X-CSRF-Token") != fixture.CSRF || len(actual.Header.Values("X-CSRF-Token")) != 1 || client.Jar != nil {
			t.Fatal("SCIM managed token revoke cookie lost exact native revoked outcome or original mutation custody")
		}
	}
	response, err := identitytest.IdentitytestSCIMManagedTokenRevokeCookie(t, ctx, request)
	readRevoked(response, err)
	// Preserve the original cookie, stored synchronizer and named intent. The
	// native owner, not a discovery/read or a helper retry, resolves this repeat.
	response, err = identitytest.IdentitytestSCIMManagedTokenRevokeCookie(t, ctx, request)
	readRevoked(response, err)
	t.Log("identitytest SCIM managed token revoke cookie verified")
}
