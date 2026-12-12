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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceOAuthWorkloadExchangeLoopback borrows the genuine original
// opaque workload access and configured Basic credential through private stdin.
// It exchanges once, observes the descendant and original source through native
// introspection, and never exports either credential or creates another identity.
func TestReferenceOAuthWorkloadExchangeLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_WORKLOAD_EXCHANGE_STDIN") != "1" {
		t.Skip("no isolated Reference workload exchange fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, ClientID, ClientSecret, SubjectToken, Scope, Resource string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatal("invalid isolated workload exchange fixture input")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference workload loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost:       2,
		MaxIdleConns:          2,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	request := identitytest.OAuthWorkloadExchangeRequest{
		Client: client, Origin: origin.String(), ClientID: fixture.ClientID,
		ClientSecret: fixture.ClientSecret, SubjectToken: fixture.SubjectToken,
		Scope: fixture.Scope, Resource: fixture.Resource,
	}
	response, err := identitytest.IdentitytestOAuthWorkloadExchange(t, ctx, request)
	if err != nil || response == nil {
		t.Fatal("real Reference standard workload exchange did not return a response")
	}
	var exchanged struct {
		AccessToken     string `json:"access_token"`
		TokenType       string `json:"token_type"`
		IssuedTokenType string `json:"issued_token_type"`
		ExpiresIn       int64  `json:"expires_in"`
		Scope           string `json:"scope"`
	}
	readReferenceWorkloadExchangeProjection(t, response, origin.String()+"/oauth2/token", &exchanged, fixture.ClientSecret, fixture.SubjectToken)
	if response.Request.GetBody != nil || response.Request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || len(response.Request.Header.Values("Authorization")) != 1 ||
		len(response.Request.Cookies()) != 0 || response.Request.Header.Get("Origin") != "" || response.Request.Header.Get("X-CSRF-Token") != "" || response.Request.Header.Get("Idempotency-Key") != "" {
		t.Fatal("real Reference workload exchange changed its nonreplayable Basic-only request")
	}
	id, secret, ok := response.Request.BasicAuth()
	if !ok || id != url.QueryEscape(fixture.ClientID) || secret != url.QueryEscape(fixture.ClientSecret) {
		t.Fatal("real Reference workload exchange replaced the original configured Basic credential")
	}
	access, err := base64.RawURLEncoding.Strict().DecodeString(exchanged.AccessToken)
	defer clear(access)
	requestedScopes := strings.Split(fixture.Scope, " ")
	slices.Sort(requestedScopes)
	if err != nil || len(exchanged.AccessToken) != 43 || len(access) != 32 || exchanged.AccessToken == fixture.SubjectToken || exchanged.TokenType != "Bearer" ||
		exchanged.IssuedTokenType != "urn:ietf:params:oauth:token-type:access_token" || exchanged.ExpiresIn < 1 || exchanged.ExpiresIn > 300 || exchanged.Scope != strings.Join(requestedScopes, " ") {
		t.Fatal("real Reference standard exchange did not disclose one distinct bounded narrowed opaque access result")
	}

	// These are observations of the two original native credentials, not
	// additional exchanges, retries, issuance or a caller-owned authority model.
	introspect := func(token string) referenceWorkloadExchangeAccessProjection {
		t.Helper()
		form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/oauth2/introspect", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal("cannot construct original Reference workload introspection")
		}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth(url.QueryEscape(fixture.ClientID), url.QueryEscape(fixture.ClientSecret))
		r.GetBody = nil
		observed, err := client.Do(r)
		if err != nil || observed == nil {
			t.Fatal("real Reference workload introspection did not return a response")
		}
		var projection referenceWorkloadExchangeAccessProjection
		readReferenceWorkloadExchangeProjection(t, observed, origin.String()+"/oauth2/introspect", &projection, fixture.ClientSecret, fixture.SubjectToken, exchanged.AccessToken)
		if !projection.Active || projection.ClientID != fixture.ClientID || projection.Subject == "" || projection.Audience != fixture.Resource || projection.Issuer != origin.String() || projection.Expiry <= time.Now().Unix() {
			t.Fatal("real Reference introspection lost current workload, client, issuer or resource binding")
		}
		return projection
	}
	child := introspect(exchanged.AccessToken)
	source := introspect(fixture.SubjectToken)
	if child.Scope != exchanged.Scope || child.Subject != source.Subject || child.Expiry > source.Expiry || source.Scope == child.Scope {
		t.Fatal("real Reference exchange lost strict scope narrowing, original source or expiry ceiling")
	}
	sourceScopes := strings.Split(source.Scope, " ")
	for _, scope := range requestedScopes {
		if !slices.Contains(sourceScopes, scope) {
			t.Fatal("real Reference descendant scope expanded original source authority")
		}
	}
	t.Log("identitytest workload exchange verified")
}

type referenceWorkloadExchangeAccessProjection struct {
	Active   bool   `json:"active"`
	ClientID string `json:"client_id"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	Issuer   string `json:"iss"`
	Scope    string `json:"scope"`
	Expiry   int64  `json:"exp"`
}

func readReferenceWorkloadExchangeProjection(t *testing.T, response *http.Response, endpoint string, target any, secrets ...string) {
	t.Helper()
	var wire json.RawMessage
	if readReferenceConsumerJSON(response, &wire) != nil {
		t.Fatal("real Reference workload response is not bounded native no-store JSON")
	}
	defer clear(wire)
	if response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request == nil || response.Request.URL == nil ||
		response.Request.URL.String() != endpoint || response.Request.Method != http.MethodPost || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("Authorization")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("real Reference workload response lost successful verified credential-free HTTPS custody")
	}
	tokens := json.NewDecoder(bytes.NewReader(wire))
	for {
		token, err := tokens.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal("real Reference workload response contains invalid JSON")
		}
		text, isText := token.(string)
		if !isText {
			continue
		}
		for _, secret := range secrets {
			if secret != "" && strings.Contains(text, secret) {
				t.Fatal("real Reference workload response disclosed original credential custody")
			}
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatal("real Reference workload response changed its exact native projection")
	}
}
