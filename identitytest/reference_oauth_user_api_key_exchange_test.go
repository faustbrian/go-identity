package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceOAuthUserAPIKeyExchangeLoopback borrows the actual original
// modern USER key and configured Basic identity through private stdin. The
// resulting access token stays in this process; only a fixed success marker
// returns to the native parent, which retains all its own authority assertions.
func TestReferenceOAuthUserAPIKeyExchangeLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_USER_API_KEY_EXCHANGE_STDIN") != "1" {
		t.Skip("no isolated Reference USER-key exchange fixture supplied")
	}
	var fixture struct {
		Origin, ReferenceOrigin, Certificate, ClientID, ClientSecret, APIKey, Scope, Resource, RequestKey, UserID, AccessSubject string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF || fixture.UserID == "" ||
		len(fixture.AccessSubject) != 43 || strings.Contains(fixture.AccessSubject, fixture.UserID) {
		t.Fatal("invalid isolated USER-key exchange fixture input")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	issuer, issuerErr := canonicalReferenceDriverOrigin(fixture.ReferenceOrigin)
	trust := x509.NewCertPool()
	if err != nil || issuerErr != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference USER-key loopback trust or issuer")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	request := identitytest.OAuthUserAPIKeyExchangeRequest{
		Client: client, Origin: origin.String(), ReferenceOrigin: issuer.String(), ClientID: fixture.ClientID,
		ClientSecret: fixture.ClientSecret, APIKey: fixture.APIKey, Scope: fixture.Scope,
		Resource: fixture.Resource, RequestKey: fixture.RequestKey,
	}
	read := func(response *http.Response, requestErr error, path string, status int, target any, secrets ...string) {
		t.Helper()
		if requestErr != nil || response == nil || response.Request == nil || response.Request.URL == nil || response.StatusCode != status ||
			response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request.URL.String() != origin.String()+path ||
			response.Request.Host != issuer.Host || response.Request.Method != http.MethodPost || response.Request.GetBody != nil ||
			len(response.Request.Cookies()) != 0 || response.Request.Header.Get("X-CSRF-Token") != "" || response.Request.Header.Get("X-API-Key") != "" ||
			response.Request.Header.Get("Origin") != fixture.ReferenceOrigin || response.Request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" ||
			len(response.Request.Header.Values("Authorization")) != 1 || len(response.Header.Values("Set-Cookie")) != 0 ||
			len(response.Header.Values("Authorization")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatal("Reference USER-key exchange lost exact verified Basic-only request or native response custody")
		}
		id, secret, ok := response.Request.BasicAuth()
		if !ok || id != url.QueryEscape(fixture.ClientID) || secret != url.QueryEscape(fixture.ClientSecret) {
			t.Fatal("Reference USER-key exchange replaced the original configured Basic identity")
		}
		var payload json.RawMessage
		if readReferenceConsumerJSON(response, &payload) != nil {
			t.Fatal("Reference USER-key exchange did not return bounded native no-store JSON")
		}
		defer clear(payload)
		tokens := json.NewDecoder(bytes.NewReader(payload))
		for {
			token, err := tokens.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal("invalid native USER-key response JSON")
			}
			text, isText := token.(string)
			if !isText {
				continue
			}
			for _, secret := range secrets {
				if secret != "" && strings.Contains(text, secret) {
					t.Fatal("Reference USER-key response disclosed original credential custody")
				}
			}
		}
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.DisallowUnknownFields()
		if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
			t.Fatal("Reference USER-key response changed its exact native projection")
		}
		if path == "/oauth2/token" {
			if len(response.Request.Header.Values("Idempotency-Key")) != 1 || response.Request.Header.Get("Idempotency-Key") != fixture.RequestKey {
				t.Fatal("Reference USER-key exchange lost the original native request key")
			}
		} else if response.Request.Header.Get("Idempotency-Key") != "" {
			t.Fatal("native introspection introduced an unselected request key")
		}
	}
	response, err := identitytest.IdentitytestOAuthUserAPIKeyExchange(t, ctx, request)
	var exchanged struct {
		AccessToken     string `json:"access_token"`
		TokenType       string `json:"token_type"`
		IssuedTokenType string `json:"issued_token_type"`
		Scope           string `json:"scope"`
		ExpiresIn       int64  `json:"expires_in"`
	}
	read(response, err, "/oauth2/token", http.StatusOK, &exchanged, fixture.ClientSecret, fixture.APIKey)
	access, decodeErr := base64.RawURLEncoding.Strict().DecodeString(exchanged.AccessToken)
	defer clear(access)
	if decodeErr != nil || len(access) != 32 || len(exchanged.AccessToken) != 43 || exchanged.AccessToken == fixture.APIKey ||
		exchanged.TokenType != "Bearer" || exchanged.IssuedTokenType != "urn:ietf:params:oauth:token-type:access_token" ||
		exchanged.Scope != fixture.Scope || exchanged.ExpiresIn < 1 || exchanged.ExpiresIn > 60 {
		t.Fatal("native USER-key exchange did not disclose one bounded access-only result for the exact requested scope")
	}
	// This explicit original replay observes native completion, not a helper
	// retry or replacement issuance. The route exposes only invalid_grant.
	response, err = identitytest.IdentitytestOAuthUserAPIKeyExchange(t, ctx, request)
	var repeated map[string]string
	read(response, err, "/oauth2/token", http.StatusBadRequest, &repeated, fixture.ClientSecret, fixture.APIKey, exchanged.AccessToken)
	if len(repeated) != 1 || repeated["error"] != "invalid_grant" {
		t.Fatal("original committed USER-key replay disclosed a token or changed native completion metadata")
	}
	form := url.Values{"token": {exchanged.AccessToken}, "token_type_hint": {"access_token"}}
	introspect, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/oauth2/introspect", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal("cannot construct native USER-key introspection")
	}
	introspect.Host = issuer.Host
	introspect.Header.Set("Origin", fixture.ReferenceOrigin)
	introspect.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	introspect.SetBasicAuth(url.QueryEscape(fixture.ClientID), url.QueryEscape(fixture.ClientSecret))
	introspect.GetBody = nil
	response, err = client.Do(introspect)
	var principal struct {
		Active   bool   `json:"active"`
		ClientID string `json:"client_id"`
		Subject  string `json:"sub"`
		Audience string `json:"aud"`
		Issuer   string `json:"iss"`
		Scope    string `json:"scope"`
		Expiry   int64  `json:"exp"`
	}
	read(response, err, "/oauth2/introspect", http.StatusOK, &principal, fixture.ClientSecret, fixture.APIKey, exchanged.AccessToken)
	if !principal.Active || principal.ClientID != fixture.ClientID || principal.Subject != fixture.AccessSubject || principal.Audience != fixture.Resource ||
		principal.Issuer != fixture.ReferenceOrigin || principal.Scope != fixture.Scope || principal.Expiry <= time.Now().Unix() || principal.Expiry > time.Now().Add(time.Minute).Unix() {
		t.Fatal("native USER-key access lost exact original USER, client, issuer, resource or scope binding")
	}
	t.Log("identitytest USER-key exchange verified")
}
