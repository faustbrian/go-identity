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
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceOAuthSessionAccessLoopback consumes only an owner's disposable
// native browser fixture through private stdin. The native parent establishes
// consent and signing authority, and owns /identity: its first authorized read
// withdraws that consent before a second read must fail. No access token or
// original credential is returned to the parent or test output.
func TestReferenceOAuthSessionAccessLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_SESSION_ACCESS_STDIN") != "1" {
		t.Skip("no isolated Reference private session access fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, CookieName, CookieValue, CSRF, PrepareKey, ExchangeKey, ResourceOrigin, ResourceCertificate string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 32768 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatal("invalid isolated private session access fixture")
	}
	origin, originErr := canonicalReferenceDriverOrigin(fixture.Origin)
	resource, resourceErr := canonicalReferenceDriverOrigin(fixture.ResourceOrigin)
	_, cookieErr := session.ParseToken(fixture.CookieValue)
	trust := x509.NewCertPool()
	if originErr != nil || resourceErr != nil || origin.String() == resource.String() || cookieErr != nil ||
		!strings.HasPrefix(fixture.CookieName, "__Host-") || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) ||
		!trust.AppendCertsFromPEM([]byte(fixture.ResourceCertificate)) || fixture.PrepareKey == fixture.ExchangeKey {
		t.Fatal("invalid private session access loopback trust or original browser fixture")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("could not create isolated original-browser jar")
	}
	jar.SetCookies(origin, []*http.Cookie{{Name: fixture.CookieName, Value: fixture.CookieValue, Path: "/", Secure: true, HttpOnly: true}})
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	read := func(response *http.Response, requestErr error, path, requestKey string, target any) {
		t.Helper()
		if requestErr != nil || response == nil || response.Request == nil || response.Request.URL == nil || response.StatusCode != http.StatusOK ||
			response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request.URL.String() != fixture.Origin+path ||
			response.Request.Method != http.MethodPost || response.Request.GetBody != nil || response.Request.Header.Get("Origin") != fixture.Origin ||
			response.Request.Header.Get("Idempotency-Key") != requestKey || len(response.Request.Header.Values("Idempotency-Key")) != 1 ||
			response.Request.Header.Get("X-CSRF-Token") != fixture.CSRF || response.Request.Header.Get("Authorization") != "" ||
			response.Request.Header.Get("Content-Type") != "application/json" || len(response.Header.Values("Set-Cookie")) != 0 ||
			len(response.Header.Values("X-CSRF-Token")) != 0 || response.Header.Get("Cache-Control") != "no-store" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("private session access changed exact native keyed browser request or response custody")
		}
		cookies := response.Request.Cookies()
		if len(cookies) != 1 || cookies[0].Name != fixture.CookieName || cookies[0].Value != fixture.CookieValue {
			t.Fatal("private session access did not retain the original native browser")
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 32769))
		defer clear(body)
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if err != nil || len(body) > 32768 || response.Body.Close() != nil || bytes.Contains(body, []byte(fixture.CookieValue)) ||
			bytes.Contains(body, []byte(fixture.CSRF)) || decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
			t.Fatal("private session access returned invalid bounded native JSON or disclosed browser custody")
		}
	}
	type completion struct {
		Outcome   string `json:"outcome"`
		CommandID string `json:"command_id"`
		Replayed  bool   `json:"replayed"`
	}
	assertCompletion := func(result completion, replayed bool, original string) {
		t.Helper()
		if _, err := identity.ParseCommandID(result.CommandID); err != nil || result.Outcome != "committed" || result.Replayed != replayed ||
			(original != "" && result.CommandID != original) {
			t.Fatal("private session access did not retain exact original native completion")
		}
	}
	prepare := identitytest.OAuthSessionAccessPrepareRequest{Client: client, Origin: fixture.Origin, CSRF: fixture.CSRF, RequestKey: fixture.PrepareKey}
	var prepared struct {
		Completion     completion `json:"completion"`
		Proof          string     `json:"proof"`
		ProofCommandID string     `json:"proof_command_id"`
		GrantID        string     `json:"grant_id"`
		ExpiresAt      time.Time  `json:"expires_at"`
	}
	response, err := identitytest.IdentitytestOAuthSessionAccessPrepare(t, ctx, prepare)
	read(response, err, "/v1/oauth-server/session-token-prepare", fixture.PrepareKey, &prepared)
	assertCompletion(prepared.Completion, false, "")
	if prepared.Proof == "" || prepared.ProofCommandID != prepared.Completion.CommandID ||
		!prepared.ExpiresAt.After(time.Now()) || prepared.ExpiresAt.After(time.Now().Add(time.Minute)) {
		t.Fatal("native preparation did not deliver original bounded continuation custody")
	}
	var replay struct {
		Completion completion `json:"completion"`
	}
	response, err = identitytest.IdentitytestOAuthSessionAccessPrepare(t, ctx, prepare)
	read(response, err, "/v1/oauth-server/session-token-prepare", fixture.PrepareKey, &replay)
	assertCompletion(replay.Completion, true, prepared.Completion.CommandID)
	exchange := identitytest.OAuthSessionAccessExchangeRequest{Client: client, Origin: fixture.Origin, CSRF: fixture.CSRF,
		RequestKey: fixture.ExchangeKey, Proof: prepared.Proof, ProofCommandID: prepared.ProofCommandID, GrantID: prepared.GrantID}
	var exchanged struct {
		Completion  completion `json:"completion"`
		AccessToken string     `json:"access_token"`
		TokenType   string     `json:"token_type"`
		ExpiresAt   time.Time  `json:"expires_at"`
		Scopes      []string   `json:"scopes"`
	}
	response, err = identitytest.IdentitytestOAuthSessionAccessExchange(t, ctx, exchange)
	read(response, err, "/v1/oauth-server/session-token", fixture.ExchangeKey, &exchanged)
	assertCompletion(exchanged.Completion, false, "")
	if exchanged.AccessToken == "" || exchanged.TokenType != "Bearer" || exchanged.Completion.CommandID == prepared.Completion.CommandID ||
		len(exchanged.Scopes) != 1 || exchanged.Scopes[0] != "identity:read" || !exchanged.ExpiresAt.After(time.Now()) ||
		exchanged.ExpiresAt.After(time.Now().Add(time.Minute)) {
		t.Fatal("native private exchange did not deliver one bounded original access-only result")
	}
	response, err = identitytest.IdentitytestOAuthSessionAccessExchange(t, ctx, exchange)
	read(response, err, "/v1/oauth-server/session-token", fixture.ExchangeKey, &replay)
	assertCompletion(replay.Completion, true, exchanged.Completion.CommandID)
	for _, status := range []int{http.StatusNoContent, http.StatusUnauthorized} {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.ResourceOrigin+"/identity", nil)
		if err != nil {
			t.Fatal("could not construct isolated native resource request")
		}
		request.Header.Set("Authorization", "Bearer "+exchanged.AccessToken)
		resourceClient := *client
		resourceClient.Jar = nil
		response, err := resourceClient.Do(request)
		if err != nil || response == nil {
			t.Fatal("native private access resource request failed")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) != 0 || response.StatusCode != status ||
			response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || !exchanged.ExpiresAt.After(time.Now()) ||
			len(response.Request.Cookies()) != 0 {
			t.Fatal("native resource did not enforce current private access and consent withdrawal before expiry")
		}
	}
	retained := jar.Cookies(origin)
	if len(retained) != 1 || retained[0].Value != fixture.CookieValue {
		t.Fatal("private session access changed original browser custody")
	}
	t.Log("identitytest private session access verified")
}
