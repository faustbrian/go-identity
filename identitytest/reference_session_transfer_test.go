package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceSessionTransferLoopback consumes only the native parent's
// original verified password session and two selected real Reference listeners.
// The helper owns the original transfer proof dialog; no proof or child bearer
// is supplied over the private fixture pipe or printed by this consumer.
func TestReferenceSessionTransferLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SESSION_TRANSFER_STDIN") != "1" {
		t.Skip("no isolated Reference session transfer fixture supplied")
	}
	var fixture struct {
		SourceBase, SourceOrigin, SourceCertificate   string
		TargetBase, TargetOrigin, TargetCertificate   string
		OriginalCookie, CSRF, GenerateKey, ConsumeKey string
		CookieName                                    string
		CookieSameSite                                http.SameSite
		TenantID                                      identity.TenantID
		UserID                                        identity.UserID
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		len(fixture.OriginalCookie) > 9216 || fixture.TenantID == "" || fixture.UserID == "" || fixture.GenerateKey == fixture.ConsumeKey {
		t.Fatal("invalid isolated Reference session transfer fixture")
	}

	endpoint := func(base, originText, certificate string) (identitytest.SessionTransferEndpoint, *url.URL) {
		t.Helper()
		physical, err := canonicalReferenceDriverOrigin(base)
		if err != nil {
			t.Fatal("invalid original Reference transfer loopback listener")
		}
		origin, err := url.Parse(originText)
		if err != nil || len(originText) > 256 || origin.Scheme != "https" || origin.User != nil || origin.Host == "" ||
			origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.RawFragment != "" ||
			origin.Opaque != "" || origin.String() != originText || strings.ToLower(origin.Host) != origin.Host || net.ParseIP(origin.Hostname()) != nil {
			t.Fatal("invalid original configured Reference transfer authority")
		}
		trust := x509.NewCertPool()
		if !trust.AppendCertsFromPEM([]byte(certificate)) {
			t.Fatal("invalid original Reference transfer certificate trust")
		}
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
			MaxConnsPerHost: 2, MaxIdleConns: 2,
			TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
		}
		t.Cleanup(transport.CloseIdleConnections)
		client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		return identitytest.SessionTransferEndpoint{Client: client, Base: physical.String(), Origin: originText}, origin
	}
	source, sourceOrigin := endpoint(fixture.SourceBase, fixture.SourceOrigin, fixture.SourceCertificate)
	target, targetOrigin := endpoint(fixture.TargetBase, fixture.TargetOrigin, fixture.TargetCertificate)
	if source.Base == target.Base || sourceOrigin.Hostname() == targetOrigin.Hostname() {
		t.Fatal("Reference transfer requires distinct listeners and configured hosts")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: fixture.CookieName, SameSite: fixture.CookieSameSite})
	if err != nil {
		t.Fatal("invalid original Reference transfer session policy")
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("invalid original Reference transfer session scope")
	}
	original, err := http.ParseSetCookie(fixture.OriginalCookie)
	if err != nil || !referenceRefreshCookieScope(original, attributes) {
		t.Fatal("invalid original Reference transfer cookie custody")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original Reference transfer session credential")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original Reference transfer synchronizer")
	}
	for _, key := range []string{fixture.GenerateKey, fixture.ConsumeKey} {
		if _, err := identity.NewIdempotencyKey([]byte(key)); err != nil {
			t.Fatal("invalid original Reference transfer request key")
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	type sessionProjection struct {
		Authenticated bool `json:"authenticated"`
		Principal     *struct {
			TenantID identity.TenantID `json:"tenantID"`
			UserID   identity.UserID   `json:"userID"`
		} `json:"principal"`
		Session *struct {
			ID                string    `json:"id"`
			IssuedAt          time.Time `json:"issuedAt"`
			LastActivityAt    time.Time `json:"lastActivityAt"`
			ExpiresAt         time.Time `json:"expiresAt"`
			AbsoluteExpiresAt time.Time `json:"absoluteExpiresAt"`
		} `json:"session"`
	}
	read := func(route identitytest.SessionTransferEndpoint, authority *url.URL, bearer string, cookie *http.Cookie) (*http.Response, sessionProjection) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, route.Base+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("cannot construct real Reference transfer session observation")
		}
		request.Host = authority.Host
		request.Header.Set("Origin", route.Origin)
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		if cookie != nil {
			request.AddCookie(cookie)
		}
		response, err := route.Client.Do(request)
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("real Reference transfer session observation did not return a response")
		}
		var observed sessionProjection
		if readReferenceConsumerJSON(response, &observed) != nil ||
			!referenceAdminInventoryHTTPS(response, route.Base+"/v1/session/get", http.MethodGet) || response.Request.Host != authority.Host ||
			response.Request.Header.Get("Origin") != route.Origin || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatal("Reference transfer session read lost verified authority or credential-free response custody")
		}
		sentCookies := response.Request.Cookies()
		if cookie == nil && len(sentCookies) != 0 || cookie != nil &&
			(len(sentCookies) != 1 || sentCookies[0].Name != cookie.Name || sentCookies[0].Value != cookie.Value) ||
			bearer == "" && response.Request.Header.Get("Authorization") != "" || bearer != "" && response.Request.Header.Get("Authorization") != "Bearer "+bearer {
			t.Fatal("Reference transfer session read mixed cookie and bearer custody")
		}
		return response, observed
	}
	requireAuthenticated := func(response *http.Response, observed sessionProjection) {
		t.Helper()
		if response.StatusCode != http.StatusOK || !observed.Authenticated || observed.Principal == nil || observed.Session == nil ||
			observed.Principal.TenantID != fixture.TenantID || observed.Principal.UserID != fixture.UserID || observed.Session.ID == "" ||
			observed.Session.IssuedAt.IsZero() || observed.Session.LastActivityAt.IsZero() || observed.Session.ExpiresAt.IsZero() || observed.Session.AbsoluteExpiresAt.IsZero() {
			t.Fatal("Reference transfer did not retain the original authenticated subject and session metadata")
		}
	}
	current, before := read(source, sourceOrigin, "", original)
	requireAuthenticated(current, before)
	// The native authenticated source read proves the delivered original cookie
	// on this TLS listener. Only original Set-Cookie metadata is transferred into
	// fixture custody; the real GET request and verified TLS remain unchanged.
	adoption := *current
	adoption.Header = current.Header.Clone()
	adoption.Header.Set("Set-Cookie", fixture.OriginalCookie)
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt original Reference transfer session metadata")
	}

	response, err := identitytest.IdentitytestSessionTransfer(t, ctx, identitytest.SessionTransferRequest{
		Source: source, Target: target, Session: adopted, CSRF: fixture.CSRF,
		GenerateKey: fixture.GenerateKey, ConsumeKey: fixture.ConsumeKey,
	})
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("typed session transfer did not return a native target HTTPS response")
	}
	defer response.Body.Close()
	if !referenceAdminInventoryHTTPS(response, target.Base+"/v1/session/transfer-consume", http.MethodPost) ||
		response.Request.Host != targetOrigin.Host || response.Request.Header.Get("Origin") != target.Origin ||
		response.Request.Header.Get("Idempotency-Key") != fixture.ConsumeKey || response.Request.GetBody != nil ||
		response.Request.ContentLength <= 0 || response.Request.ContentLength > 16384 || response.Request.URL.RawQuery != "" ||
		response.Request.Header.Get("Authorization") != "" || response.Request.Header.Get("X-CSRF-Token") != "" || response.Request.Header.Get("X-API-Key") != "" {
		t.Fatal("typed session transfer changed native target route or request custody")
	}
	cookies := response.Request.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-identity_flow" || cookies[0].Value == "" || cookies[0].Value == original.Value {
		t.Fatal("typed session transfer forwarded source custody instead of the original target flow cookie")
	}
	var consumed struct {
		CommitOutcome string `json:"commitOutcome"`
		CommandID     string `json:"commandID"`
		Token         string `json:"token"`
		Proof         string `json:"proof"`
	}
	if readReferenceConsumerJSON(response, &consumed) != nil || response.StatusCode != http.StatusOK || consumed.CommitOutcome != "committed" ||
		consumed.Token == "" || consumed.Token == original.Value || consumed.Proof != "" ||
		len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("typed session transfer did not return exactly one native response-only child")
	}
	if _, err := identity.ParseCommandID(consumed.CommandID); err != nil {
		t.Fatal("typed session transfer lost the native committed consumption identity")
	}
	if _, err := session.ParseToken(consumed.Token); err != nil {
		t.Fatal("typed session transfer returned an invalid native child credential")
	}
	childResponse, child := read(target, targetOrigin, consumed.Token, nil)
	requireAuthenticated(childResponse, child)
	if child.Session.ID == before.Session.ID || !child.Session.IssuedAt.Equal(before.Session.IssuedAt) ||
		!child.Session.LastActivityAt.Equal(before.Session.LastActivityAt) || !child.Session.ExpiresAt.Equal(before.Session.ExpiresAt) ||
		!child.Session.AbsoluteExpiresAt.Equal(before.Session.AbsoluteExpiresAt) {
		t.Fatal("typed session transfer changed the source session lifetime or reused its identity")
	}
	afterResponse, after := read(source, sourceOrigin, "", original)
	requireAuthenticated(afterResponse, after)
	if *before.Session != *after.Session || *before.Principal != *after.Principal || source.Client.Jar != nil || target.Client.Jar != nil {
		t.Fatal("typed session transfer changed retained source authority or adopted ambient custody")
	}
	t.Log("identitytest native session transfer verified")
}
