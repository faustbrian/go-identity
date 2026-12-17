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
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceOAuthDeviceBasicLoopback is copied unchanged into a clean
// external consumer. Borrowed registered custody arrives only on private stdin;
// original native JSON leaves only on inherited FD3. Stdout has a fixed marker.
// The Reference parent owns the genuine human browser and durable assertions.
func TestReferenceOAuthDeviceBasicLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_DEVICE_BASIC_STDIN") != "1" {
		t.Skip("no isolated Reference confidential device fixture supplied")
	}
	result := os.NewFile(3, "private-native-response")
	if result == nil {
		t.Fatal("private native response descriptor unavailable")
	}
	defer result.Close()
	var fixture struct {
		Origin, ReferenceOrigin, Certificate, ClientID, ClientSecret, Scope, Resource, DeviceCode, Phase string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.ClientID != "reference-confidential-device" || !referenceBasicDeviceCanonical(fixture.ClientSecret) ||
		fixture.Scope != "identity:read" || fixture.Resource != "https://resource.example" ||
		fixture.Phase != "issue" && fixture.Phase != "pending" && fixture.Phase != "denied" && fixture.Phase != "slow_down" && fixture.Phase != "poll" ||
		fixture.Phase == "issue" && fixture.DeviceCode != "" || fixture.Phase != "issue" && !referenceBasicDeviceCanonical(fixture.DeviceCode) {
		t.Fatal("invalid bounded private confidential device fixture")
	}
	origin, err := referenceBasicDeviceOrigin(fixture.Origin)
	issuer, issuerErr := referenceBasicDeviceOrigin(fixture.ReferenceOrigin)
	trust := x509.NewCertPool()
	if err != nil || issuerErr != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid original confidential device trust or issuer")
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
	path, status := "/oauth2/device_authorization", http.StatusOK
	if fixture.Phase == "issue" {
		response, requestErr = identitytest.IdentitytestOAuthDeviceBasicAuthorization(t, ctx, identitytest.OAuthDeviceBasicAuthorizationRequest{
			Client: client, Origin: fixture.Origin, ReferenceOrigin: fixture.ReferenceOrigin,
			ClientID: fixture.ClientID, ClientSecret: fixture.ClientSecret, Scope: fixture.Scope, Resource: fixture.Resource,
		})
	} else {
		path = "/oauth2/token"
		if fixture.Phase == "pending" || fixture.Phase == "denied" || fixture.Phase == "slow_down" {
			status = http.StatusBadRequest
		}
		response, requestErr = identitytest.IdentitytestOAuthDeviceBasicPoll(t, ctx, identitytest.OAuthDeviceBasicPollRequest{
			Client: client, Origin: fixture.Origin, ReferenceOrigin: fixture.ReferenceOrigin,
			ClientID: fixture.ClientID, ClientSecret: fixture.ClientSecret, DeviceCode: fixture.DeviceCode,
		})
	}
	if response != nil && response.Body != nil {
		defer response.Body.Close()
	}
	if requestErr != nil || response == nil || response.Body == nil || response.StatusCode != status || response.ProtoMajor != 1 ||
		response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 {
		t.Fatal("one-shot confidential operation did not return expected verified native HTTPS")
	}
	request := response.Request
	wantAuthorization := "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(fixture.ClientID)+":"+url.QueryEscape(fixture.ClientSecret)))
	if request == nil || request.URL == nil || request.URL.String() != origin.String()+path || request.URL.RawPath != "" || request.Host != issuer.Host ||
		request.Method != http.MethodPost || request.GetBody != nil || request.Header.Get("Origin") != fixture.ReferenceOrigin ||
		request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || len(request.Header.Values("Authorization")) != 1 || request.Header.Get("Authorization") != wantAuthorization ||
		len(request.Cookies()) != 0 || client.Jar != nil || response.Header.Get("Content-Type") != "application/json" ||
		response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("one-shot confidential operation changed native request or response custody")
	}
	for _, header := range []string{"Proxy-Authorization", "Idempotency-Key", "X-CSRF-Token", "X-API-Key"} {
		if len(request.Header.Values(header)) != 0 {
			t.Fatal("confidential device introduced unselected authority")
		}
	}
	for _, header := range []string{"Set-Cookie", "Authorization", "X-CSRF-Token", "Location"} {
		if len(response.Header.Values(header)) != 0 {
			t.Fatal("native confidential response introduced browser custody or redirect")
		}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	defer clear(body)
	if closeErr := response.Body.Close(); err != nil || closeErr != nil || len(body) == 0 || len(body) > 16384 || bytes.Contains(body, []byte(fixture.ClientSecret)) {
		t.Fatal("native confidential response exceeded private transfer bounds or leaked client custody")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || fields == nil {
		t.Fatal("native confidential response was not a bounded JSON object")
	}
	if fixture.Phase == "pending" || fixture.Phase == "denied" || fixture.Phase == "slow_down" {
		wantError := "authorization_pending"
		if fixture.Phase == "denied" {
			wantError = "access_denied"
		}
		if fixture.Phase == "slow_down" {
			wantError = "slow_down"
		}
		var code string
		if len(fields) != 1 || json.Unmarshal(fields["error"], &code) != nil || code != wantError {
			t.Fatal("original confidential poll did not retain selected native error outcome")
		}
	} else if fixture.Phase == "issue" && len(fields) != 6 || fixture.Phase == "poll" && len(fields) != 5 {
		t.Fatal("native confidential response changed closed issuance or token shape")
	}
	// The native parent validates original codes, configured URIs, timing,
	// scope and token separation before accepting any transferred response.
	written, writeErr := result.Write(body)
	if closeErr := result.Close(); writeErr != nil || closeErr != nil || written != len(body) {
		t.Fatal("cannot transfer complete original confidential response")
	}
	t.Log("identitytest original confidential device " + fixture.Phase + " verified")
}

func referenceBasicDeviceCanonical(wire string) bool {
	if len(wire) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(wire)
	defer clear(decoded)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == wire
}

func referenceBasicDeviceOrigin(text string) (*url.URL, error) {
	u, err := url.Parse(text)
	if len(text) > 256 || err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() != "127.0.0.1" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, os.ErrInvalid
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || u.Host != "127.0.0.1:"+strconv.Itoa(port) || u.String() != text {
		return nil, os.ErrInvalid
	}
	return u, nil
}
