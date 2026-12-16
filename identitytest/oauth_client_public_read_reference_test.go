package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestOAuthClientPublicReadReferenceLoopback borrows the native parent's
// original session after its management grant has been removed. The private
// pipe carries only original cookie metadata and the genuinely registered ID.
// As in the completed-MFA consumer, metadata adoption follows a real native
// session observation; neither reconstructed metadata nor TLS grants authority.
func TestOAuthClientPublicReadReferenceLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_CLIENT_PUBLIC_READ_STDIN") != "1" {
		t.Skip("no isolated Reference public client read fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, SigninSetCookie, CookieName, ClientID string
		SameSite                                                   int
		Public                                                     bool
	}
	const limit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > limit || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF || len(fixture.SigninSetCookie) == 0 || len(fixture.SigninSetCookie) > 9216 || len(fixture.ClientID) != 30 {
		t.Fatal("invalid private public client read fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid original public client read loopback trust")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: fixture.CookieName, SameSite: http.SameSite(fixture.SameSite)})
	if err != nil {
		t.Fatal("invalid original public client read cookie policy")
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("invalid original public client read cookie scope")
	}
	original, err := http.ParseSetCookie(fixture.SigninSetCookie)
	if err != nil || !referenceRefreshCookieScope(original, attributes) {
		t.Fatal("invalid original public client read cookie")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original public client read credential")
	}
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		DisableKeepAlives: true, MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	observe, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot construct original native session observation")
	}
	observe.AddCookie(original)
	observed, err := client.Do(observe)
	if err != nil || observed == nil {
		t.Fatal("original native session observation failed")
	}
	var current referenceSessionProjection
	if readReferenceConsumerJSON(observed, &current) != nil || observed.StatusCode != http.StatusOK || observed.TLS == nil || len(observed.TLS.VerifiedChains) == 0 ||
		!current.Authenticated || current.Principal == nil || current.Principal.TenantID == "" || current.Principal.UserID == "" || current.Session == nil || current.Session.ID == "" ||
		len(observed.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("native session did not authenticate the original ordinary cookie")
	}
	adoption := *observed
	adoption.Header = http.Header{"Set-Cookie": {fixture.SigninSetCookie}}
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt original successful session metadata")
	}
	request := identitytest.OAuthClientPublicReadRequest{Client: client, Origin: fixture.Origin, Session: &adopted, ClientID: fixture.ClientID}
	read := func(authenticated bool) map[string]json.RawMessage {
		t.Helper()
		response, callErr := identitytest.IdentitytestOAuthClientPublicRead(t, ctx, request)
		if callErr != nil || response == nil || response.Body == nil {
			t.Fatal("native public client read returned no original response")
		}
		defer response.Body.Close()
		status := http.StatusForbidden
		if authenticated {
			status = http.StatusOK
		}
		r := response.Request
		path := "/v1/oauth-server/client-get-public?" + url.Values{"clientID": {fixture.ClientID}}.Encode()
		if response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || r == nil || r.URL == nil || r.URL.String() != fixture.Origin+path ||
			r.Method != http.MethodGet || r.ContentLength != 0 || r.GetBody != nil || len(r.TransferEncoding) != 0 ||
			response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("public client read changed original verified request or native response custody")
		}
		for _, header := range []string{"Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
			if len(r.Header.Values(header)) != 0 {
				t.Fatal("public client read introduced management or mutation authority")
			}
		}
		for _, header := range []string{"Set-Cookie", "Authorization", "X-CSRF-Token", "Location"} {
			if len(response.Header.Values(header)) != 0 {
				t.Fatal("public client read returned credentials or redirects")
			}
		}
		cookies := r.Cookies()
		if authenticated && (len(cookies) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value) || !authenticated && len(r.Header.Values("Cookie")) != 0 {
			t.Fatal("public client read substituted original session custody")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		defer clear(body)
		if readErr != nil || len(body) > 4096 || bytes.Contains(body, []byte(original.Value)) {
			t.Fatal("public client response lost bounded credential-free custody")
		}
		for _, values := range response.Header {
			for _, value := range values {
				if strings.Contains(value, original.Value) {
					t.Fatal("public client response headers disclosed session custody")
				}
			}
		}
		var result map[string]json.RawMessage
		if json.Unmarshal(body, &result) != nil || result == nil {
			t.Fatal("public client read did not return a bounded native JSON object")
		}
		return result
	}
	result := read(true)
	var metadata map[string]json.RawMessage
	var id string
	var public bool
	if len(result) != 1 || json.Unmarshal(result["client"], &metadata) != nil || len(metadata) != 2 || json.Unmarshal(metadata["client_id"], &id) != nil || id != fixture.ClientID || json.Unmarshal(metadata["public"], &public) != nil || public != fixture.Public {
		t.Fatal("ordinary current session did not receive the exact native two-field public projection")
	}
	request.Session = nil
	denied := read(false)
	var code string
	if len(denied) != 1 || json.Unmarshal(denied["error"], &code) != nil || code != "authorization_denied" {
		t.Fatal("anonymous public client read changed native denial")
	}
	t.Log("identitytest authenticated OAuth public client read verified")
}
