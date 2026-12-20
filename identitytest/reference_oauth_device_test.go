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
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceOAuthDeviceLoopback is also copied unchanged into the clean
// external consumer. Each invocation receives one finite operation through
// private stdin, invokes the published helper once and transfers only its
// original bounded native JSON through an exclusive mode-0600 result file.
// The parent alone owns the browser, approval, timing and consume-once checks.
func TestReferenceOAuthDeviceLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_DEVICE_STDIN") != "1" {
		t.Skip("no isolated Reference public device fixture supplied")
	}
	var fixture struct {
		Origin, ReferenceOrigin, Certificate, ClientID, Scope, Resource, DeviceCode, Phase, OutputPath string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		!filepath.IsAbs(fixture.OutputPath) || len(fixture.OutputPath) > 4096 || fixture.ClientID == "" || fixture.Scope == "" || fixture.Resource == "" ||
		fixture.Phase != "issue" && fixture.Phase != "poll" && fixture.Phase != "expired" || fixture.Phase == "issue" && fixture.DeviceCode != "" || fixture.Phase != "issue" && !referenceDeviceConsumerCanonicalSecret(fixture.DeviceCode) {
		t.Fatal("invalid bounded private Reference device fixture")
	}
	origin, err := referenceDeviceConsumerOrigin(fixture.Origin)
	issuer, issuerErr := referenceDeviceConsumerOrigin(fixture.ReferenceOrigin)
	trust := x509.NewCertPool()
	if err != nil || issuerErr != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid original Reference device loopback trust or issuer")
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
	var response *http.Response
	var requestErr error
	path := "/oauth2/device_authorization"
	if fixture.Phase == "issue" {
		response, requestErr = identitytest.IdentitytestOAuthDeviceAuthorization(t, ctx, identitytest.OAuthDeviceAuthorizationRequest{
			Client: client, Origin: fixture.Origin, ReferenceOrigin: fixture.ReferenceOrigin, ClientID: fixture.ClientID,
			Scope: fixture.Scope, Resource: fixture.Resource,
		})
	} else {
		path = "/oauth2/token"
		response, requestErr = identitytest.IdentitytestOAuthDevicePoll(t, ctx, identitytest.OAuthDevicePollRequest{
			Client: client, Origin: fixture.Origin, ReferenceOrigin: fixture.ReferenceOrigin,
			ClientID: fixture.ClientID, DeviceCode: fixture.DeviceCode,
		})
	}
	if response != nil && response.Body != nil {
		defer response.Body.Close()
	}
	wantStatus := http.StatusOK
	if fixture.Phase == "expired" {
		wantStatus = http.StatusBadRequest
	}
	if requestErr != nil || response == nil || response.Body == nil || response.StatusCode != wantStatus || response.ProtoMajor != 1 ||
		response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 {
		t.Fatal("one-shot device operation did not return expected verified native HTTPS")
	}
	request := response.Request
	if request == nil || request.URL == nil || request.URL.String() != origin.String()+path || request.URL.RawPath != "" || request.Host != issuer.Host ||
		request.Method != http.MethodPost || request.GetBody != nil || request.Header.Get("Origin") != fixture.ReferenceOrigin ||
		request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || len(request.Cookies()) != 0 || client.Jar != nil ||
		response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("one-shot device operation changed native request or response custody")
	}
	for _, header := range []string{"Authorization", "Proxy-Authorization", "Idempotency-Key", "X-CSRF-Token", "X-API-Key"} {
		if len(request.Header.Values(header)) != 0 {
			t.Fatal("public device request introduced unselected authority")
		}
	}
	for _, header := range []string{"Set-Cookie", "Authorization", "X-CSRF-Token", "Location"} {
		if len(response.Header.Values(header)) != 0 {
			t.Fatal("native device response introduced browser custody or redirect")
		}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	defer clear(body)
	if closeErr := response.Body.Close(); err != nil || closeErr != nil || len(body) == 0 || len(body) > 16384 {
		t.Fatal("native device response exceeded private transfer bounds")
	}
	fields := make(map[string]json.RawMessage)
	if json.Unmarshal(body, &fields) != nil {
		t.Fatal("native device response was not a bounded JSON object")
	}
	if fixture.Phase == "issue" {
		var issued struct {
			DeviceCode              string `json:"device_code"`
			UserCode                string `json:"user_code"`
			VerificationURI         string `json:"verification_uri"`
			VerificationURIComplete string `json:"verification_uri_complete"`
			ExpiresIn               int64  `json:"expires_in"`
			Interval                int64  `json:"interval"`
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if len(fields) != 6 || decoder.Decode(&issued) != nil || decoder.Decode(new(any)) != io.EOF ||
			!referenceDeviceConsumerCanonicalSecret(issued.DeviceCode) || len(issued.UserCode) != 9 || issued.UserCode[4] != '-' ||
			issued.VerificationURI != fixture.ReferenceOrigin+"/v1/oauth-server/device-inspect" || issued.VerificationURIComplete != issued.VerificationURI+"?"+(url.Values{"user_code": {issued.UserCode}}).Encode() ||
			issued.ExpiresIn < 1 || issued.ExpiresIn > 60 || issued.Interval != 5 {
			t.Fatal("original device issuance changed its exact native code, URI or timing projection")
		}
	} else if fixture.Phase == "expired" {
		var condition string
		if len(fields) != 1 || json.Unmarshal(fields["error"], &condition) != nil || condition != "expired_token" {
			t.Fatal("original public device poll did not retain the exact token-free expiry outcome")
		}
	} else {
		var tokens struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			TokenType    string `json:"token_type"`
			Scope        string `json:"scope"`
			ExpiresIn    int64  `json:"expires_in"`
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if len(fields) != 5 || decoder.Decode(&tokens) != nil || decoder.Decode(new(any)) != io.EOF ||
			!referenceDeviceConsumerCanonicalSecret(tokens.AccessToken) || !referenceDeviceConsumerCanonicalSecret(tokens.RefreshToken) ||
			tokens.AccessToken == tokens.RefreshToken || tokens.AccessToken == fixture.DeviceCode || tokens.RefreshToken == fixture.DeviceCode ||
			tokens.TokenType != "Bearer" || tokens.Scope != fixture.Scope || tokens.ExpiresIn < 1 || tokens.ExpiresIn > 60 {
			t.Fatal("first approved device poll changed exact native token custody or scope")
		}
	}
	result, err := os.OpenFile(fixture.OutputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal("cannot create exclusive private native device response")
	}
	written, writeErr := result.Write(body)
	closeErr := result.Close()
	if writeErr != nil || closeErr != nil || written != len(body) {
		t.Fatal("cannot transfer complete original native device response")
	}
	t.Log("identitytest original public device " + fixture.Phase + " verified")
}

func referenceDeviceConsumerCanonicalSecret(wire string) bool {
	if len(wire) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(wire)
	defer clear(decoded)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == wire
}

func referenceDeviceConsumerOrigin(text string) (*url.URL, error) {
	invalid := os.ErrInvalid
	u, err := url.Parse(text)
	if len(text) > 256 || err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() != "127.0.0.1" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || strings.Contains(text, "\\") {
		return nil, invalid
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || u.Host != "127.0.0.1:"+strconv.Itoa(port) || u.String() != text {
		return nil, invalid
	}
	return u, nil
}
