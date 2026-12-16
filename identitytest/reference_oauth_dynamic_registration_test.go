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
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceOAuthDynamicRegistrationLoopback is copied unchanged into the
// external consumer. Its native Reference parent selects registration and
// explicitly provisions the original disposable initial token using public
// administration before passing custody through private stdin. The child
// performs only one public registration; it neither provisions nor retries.
// The parent owns the exclusive public-result file and removes it after use.
func TestReferenceOAuthDynamicRegistrationLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_DYNAMIC_REGISTRATION_STDIN") != "1" {
		t.Skip("no isolated selected Reference registration fixture supplied")
	}
	var fixture struct {
		Origin, ReferenceOrigin, Certificate, InitialAccessToken, RedirectURI, OutputPath string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		len(fixture.InitialAccessToken) == 0 || len(fixture.InitialAccessToken) > 8192 || len(fixture.RedirectURI) == 0 || len(fixture.RedirectURI) > 2048 ||
		!filepath.IsAbs(fixture.OutputPath) || len(fixture.OutputPath) > 4096 {
		t.Fatal("invalid bounded private Reference registration fixture")
	}
	issuer, err := url.Parse(fixture.ReferenceOrigin)
	trust := x509.NewCertPool()
	if err != nil || issuer == nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid original Reference registration trust")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		Protocols:       protocols, DisableKeepAlives: true, MaxConnsPerHost: 1,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	response, err := identitytest.IdentitytestOAuthDynamicRegistration(t, ctx, identitytest.OAuthDynamicRegistrationRequest{
		Client: client, Origin: fixture.Origin, ReferenceOrigin: fixture.ReferenceOrigin, InitialAccessToken: fixture.InitialAccessToken,
		Public: true, RedirectURIs: []string{fixture.RedirectURI}, GrantTypes: []string{"authorization_code", "refresh_token"},
		ResponseTypes: []string{"code"}, AuthenticationMethod: "none", Scope: "identity:read", ClientName: "Reference native registration",
	})
	if response != nil && response.Body != nil {
		defer response.Body.Close()
	}
	if err != nil || response == nil || response.Body == nil || response.StatusCode != http.StatusCreated || response.ProtoMajor != 1 ||
		response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 {
		t.Fatal("one-shot registration did not return created native verified HTTPS response")
	}
	request := response.Request
	if request == nil || request.URL == nil || request.URL.String() != fixture.Origin+"/oauth2/register" || request.URL.RawPath != "" ||
		request.Host != issuer.Host || request.Method != http.MethodPost || request.GetBody != nil ||
		request.Header.Get("Authorization") != "Bearer "+fixture.InitialAccessToken || request.Header.Get("Origin") != fixture.ReferenceOrigin ||
		request.Header.Get("Content-Type") != "application/json" || len(request.Cookies()) != 0 || client.Jar != nil ||
		response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" ||
		response.Header.Get("Pragma") != "no-cache" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("one-shot registration changed original request or native response custody")
	}
	for _, header := range []string{"Proxy-Authorization", "Idempotency-Key", "X-CSRF-Token", "X-API-Key"} {
		if len(request.Header.Values(header)) != 0 {
			t.Fatal("registration introduced unselected authority")
		}
	}
	for _, header := range []string{"Set-Cookie", "Authorization", "X-CSRF-Token", "Location"} {
		if len(response.Header.Values(header)) != 0 {
			t.Fatal("native registration response introduced credentials or redirect")
		}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	defer clear(body)
	if closeErr := response.Body.Close(); err != nil || closeErr != nil || len(body) == 0 || len(body) > 16384 || bytes.Contains(body, []byte(fixture.InitialAccessToken)) {
		t.Fatal("native registration response exceeded bounds or disclosed initial authorization")
	}
	for _, values := range response.Header {
		for _, value := range values {
			if strings.Contains(value, fixture.InitialAccessToken) {
				t.Fatal("native registration header disclosed initial authorization")
			}
		}
	}
	var result map[string]any
	if json.Unmarshal(body, &result) != nil || len(result) != 8 {
		t.Fatal("public registration did not return exact credential-free native projection")
	}
	id, ok := result["client_id"].(string)
	if !ok || !strings.HasPrefix(id, "managed.") {
		t.Fatal("native registration did not return a managed client identity")
	}
	if _, err := identity.ParseSubjectID(strings.TrimPrefix(id, "managed.")); err != nil {
		t.Fatal("native registration returned an invalid managed client identity")
	}
	want := map[string]any{
		"client_id": id, "public": true, "redirect_uris": []any{fixture.RedirectURI},
		"grant_types": []any{"authorization_code", "refresh_token"}, "response_types": []any{"code"},
		"token_endpoint_auth_method": "none", "scope": "identity:read", "client_name": "Reference native registration",
	}
	if !reflect.DeepEqual(result, want) {
		t.Fatal("public registration changed exact accepted metadata or exposed secret or management custody")
	}
	output, err := os.OpenFile(fixture.OutputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal("cannot create exclusive private public-registration result")
	}
	written, writeErr := output.Write(body)
	closeErr := output.Close()
	if writeErr != nil || closeErr != nil || written != len(body) {
		t.Fatal("cannot transfer complete original public-registration result")
	}
	t.Log("identitytest original public dynamic registration verified")
}
