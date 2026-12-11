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
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceSessionCookieRefreshLoopback consumes one already eligible
// ordinary session from the native Reference harness's bounded private pipe.
// The harness verifies genuine signup/signin before transferring the exact
// original Set-Cookie metadata; this child independently verifies its current
// authority over HTTPS. No credential is returned to the parent or logged.
func TestReferenceSessionCookieRefreshLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SESSION_COOKIE_REFRESH_STDIN") != "1" {
		t.Skip("no isolated Reference session cookie refresh fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, OriginalCookie, CSRF, SessionID, TenantID, UserID string
		ExpectedVersion                                                        uint64
		AbsoluteExpiresAt                                                      time.Time
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.SessionID == "" || fixture.TenantID == "" || fixture.UserID == "" || fixture.ExpectedVersion == 0 || fixture.ExpectedVersion == ^uint64(0) ||
		!fixture.AbsoluteExpiresAt.After(time.Now()) || len(fixture.OriginalCookie) > 9216 {
		t.Fatal("invalid isolated Reference refresh fixture input")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference refresh loopback trust")
	}
	// These are the exact native selections in configureReferenceSignin and
	// configureReferenceSessionRefresh, not configurable companion profiles.
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("invalid original Reference refresh session policy")
	}
	sessionAttributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("invalid Reference refresh session scope")
	}
	csrfPolicy, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_refresh_csrf", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal("invalid Reference refresh synchronizer policy")
	}
	csrfAttributes, err := csrfPolicy.DeletionAttributes()
	if err != nil {
		t.Fatal("invalid Reference refresh synchronizer scope")
	}
	original, err := http.ParseSetCookie(fixture.OriginalCookie)
	if err != nil || !referenceRefreshCookieScope(original, sessionAttributes) || original.MaxAge <= 0 || !original.Expires.After(time.Now()) || original.Expires.After(fixture.AbsoluteExpiresAt) {
		t.Fatal("invalid original Reference refresh cookie custody")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original Reference refresh credential")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original Reference refresh synchronizer")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// The native parent gives this already eligible child a 15-second budget.
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	verified := func(response *http.Response, method, path string) bool {
		return response != nil && response.TLS != nil && response.TLS.HandshakeComplete && len(response.TLS.VerifiedChains) != 0 &&
			response.Request != nil && response.Request.URL != nil && response.Request.Method == method && response.Request.URL.String() == origin.String()+path
	}
	read := func(cookies []*http.Cookie, version uint64) *http.Response {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("cannot construct real Reference refresh session read")
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil || response == nil {
			t.Fatal("real Reference refresh session read did not return a response")
		}
		var current struct {
			Authenticated bool `json:"authenticated"`
			Principal     *struct {
				TenantID string `json:"tenantID"`
				UserID   string `json:"userID"`
			} `json:"principal"`
			Session *struct {
				ID                string    `json:"id"`
				AbsoluteExpiresAt time.Time `json:"absoluteExpiresAt"`
			} `json:"session"`
		}
		if readReferenceConsumerJSON(response, &current) != nil || !verified(response, http.MethodGet, "/v1/session/get") || response.StatusCode != http.StatusOK ||
			!current.Authenticated || current.Principal == nil || current.Session == nil || current.Principal.TenantID != fixture.TenantID || current.Principal.UserID != fixture.UserID ||
			current.Session.ID != fixture.SessionID || !current.Session.AbsoluteExpiresAt.Equal(fixture.AbsoluteExpiresAt) || len(response.Header.Values("Set-Cookie")) != 0 ||
			len(response.Header.Values("X-Session-Version")) != 1 || response.Header.Get("X-Session-Version") != strconv.FormatUint(version, 10) {
			t.Fatal("real Reference refresh cookie changed its original session, principal, version or absolute expiry")
		}
		return response
	}
	originalRead := read([]*http.Cookie{original}, fixture.ExpectedVersion)
	// The private bridge copies already validated original response metadata;
	// it never mints substitute authority. A real authenticated GET above binds
	// the transferred original cookie to this exact verified HTTPS connection.
	adoption := *originalRead
	adoption.Header = originalRead.Header.Clone()
	adoption.Header.Set("Set-Cookie", fixture.OriginalCookie)
	signinURL := *origin
	signinURL.Path = "/v1/password/signin"
	adoption.Request = &http.Request{Method: http.MethodPost, URL: &signinURL}
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt transferred original Reference refresh metadata")
	}
	response, err := identitytest.IdentitytestSessionCookieRefresh(t, ctx, identitytest.SessionCookieRefreshRequest{
		Client: client, Origin: origin.String(), Session: adopted, CSRF: fixture.CSRF, ExpectedVersion: fixture.ExpectedVersion,
	})
	if err != nil || response == nil {
		t.Fatal("real Reference cookie refresh did not return a response")
	}
	var result struct {
		Version       uint64 `json:"version"`
		CommandID     string `json:"commandID"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	if readReferenceConsumerJSON(response, &result) != nil || !verified(response, http.MethodPost, "/v1/session/refresh") || response.StatusCode != http.StatusOK ||
		result.CommitOutcome != "committed" || result.Error != "" || result.Version != fixture.ExpectedVersion+1 || len(response.Header.Values("Set-Cookie")) != 2 ||
		response.Request.Header.Get("Origin") != fixture.Origin || response.Request.Header.Get("X-CSRF-Token") != fixture.CSRF ||
		len(response.Request.Header.Values("Idempotency-Key")) != 0 || response.Request.GetBody != nil {
		t.Fatal("real Reference cookie refresh did not retain its exact committed native outcome")
	}
	if _, err := identity.ParseCommandID(result.CommandID); err != nil {
		t.Fatal("real Reference cookie refresh lacks a canonical command identity")
	}
	var successor, synchronizer *http.Cookie
	for _, line := range response.Header.Values("Set-Cookie") {
		if len(line) > 9216 {
			t.Fatal("real Reference refresh cookie exceeded the original native envelope")
		}
		cookie, err := http.ParseSetCookie(line)
		if err != nil {
			t.Fatal("real Reference refresh successor cookie was malformed")
		}
		var attributes http.Cookie
		switch cookie.Name {
		case sessionAttributes.Name:
			if successor != nil {
				t.Fatal("real Reference refresh duplicated session custody")
			}
			successor, attributes = cookie, sessionAttributes
		case csrfAttributes.Name:
			if synchronizer != nil {
				t.Fatal("real Reference refresh duplicated synchronizer custody")
			}
			synchronizer, attributes = cookie, csrfAttributes
		default:
			t.Fatal("real Reference refresh issued an unrelated cookie")
		}
		if !referenceRefreshCookieScope(cookie, attributes) || cookie.Value == "" || cookie.MaxAge <= 0 || cookie.MaxAge > original.MaxAge ||
			!cookie.Expires.After(time.Now()) || cookie.Expires.After(fixture.AbsoluteExpiresAt) {
			t.Fatal("real Reference refresh weakened cookie scope or renewed the original absolute lifetime")
		}
	}
	if successor == nil || synchronizer == nil || successor.Value == original.Value || synchronizer.Value == fixture.CSRF || successor.Value == synchronizer.Value {
		t.Fatal("real Reference refresh did not deliver distinct rotated session and synchronizer custody")
	}
	if _, err := session.ParseToken(successor.Value); err != nil {
		t.Fatal("real Reference refresh successor credential was malformed")
	}
	if _, err := session.ParseCSRFToken(synchronizer.Value); err != nil {
		t.Fatal("real Reference refresh successor synchronizer was malformed")
	}
	replacements := []*http.Cookie{successor, synchronizer}
	read(replacements, result.Version)
	signout, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/session/signout", strings.NewReader("{}"))
	if err != nil {
		t.Fatal("cannot construct real Reference refresh successor signout")
	}
	signout.Header.Set("Origin", origin.String())
	signout.Header.Set("Content-Type", "application/json")
	signout.Header.Set("X-CSRF-Token", synchronizer.Value)
	for _, cookie := range replacements {
		signout.AddCookie(cookie)
	}
	signout.GetBody = nil
	signedOut, err := client.Do(signout)
	if err != nil || signedOut == nil {
		t.Fatal("real Reference refresh successor signout did not return a response")
	}
	var terminal struct {
		SignedOut     bool   `json:"signedOut"`
		ClearBearer   bool   `json:"clearBearer"`
		CommandID     string `json:"commandID"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	if readReferenceConsumerJSON(signedOut, &terminal) != nil || !verified(signedOut, http.MethodPost, "/v1/session/signout") || signedOut.StatusCode != http.StatusOK ||
		!terminal.SignedOut || terminal.ClearBearer || terminal.CommitOutcome != "committed" || terminal.Error != "" || len(signedOut.Header.Values("Set-Cookie")) != 2 {
		t.Fatal("real Reference refresh successor did not commit native signout")
	}
	if _, err := identity.ParseCommandID(terminal.CommandID); err != nil {
		t.Fatal("real Reference refresh successor signout lacks a canonical command identity")
	}
	cleared := make(map[string]bool, 2)
	for _, cookie := range signedOut.Cookies() {
		attributes := sessionAttributes
		if cookie.Name == csrfAttributes.Name {
			attributes = csrfAttributes
		}
		if !referenceRefreshCookieScope(cookie, attributes) || cleared[cookie.Name] || cookie.Value != "" || cookie.MaxAge >= 0 || !cookie.Expires.Equal(attributes.Expires) {
			t.Fatal("real Reference refresh successor signout did not clear the exact native cookie scope")
		}
		cleared[cookie.Name] = true
	}
	if len(cleared) != 2 || !cleared[sessionAttributes.Name] || !cleared[csrfAttributes.Name] {
		t.Fatal("real Reference refresh successor signout retained cookie custody")
	}
	t.Log("identitytest session cookie refresh verified")
}

func referenceRefreshCookieScope(cookie *http.Cookie, attributes http.Cookie) bool {
	return cookie != nil && cookie.Valid() == nil && cookie.Name == attributes.Name && cookie.Domain == "" && cookie.Path == attributes.Path &&
		cookie.Secure && cookie.HttpOnly == attributes.HttpOnly && cookie.SameSite == attributes.SameSite && !cookie.Partitioned && len(cookie.Unparsed) == 0
}
