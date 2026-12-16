//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func proveReferenceConfidentialOIDCHumanExchangeHTTPIntrospection(t *testing.T, ctx context.Context, client *http.Client, origin string, fixture referenceHumanExchangeFixture, user identity.UserID, sourceAccess, childAccess string) {
	t.Helper()
	protocol := *client
	protocol.Jar = nil
	protocol.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var sourceExpiry int64
	for _, token := range []struct{ name, access string }{{"source", sourceAccess}, {"child", childAccess}} {
		form := url.Values{"token": {token.access}, "token_type_hint": {"access_token"}}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/oauth2/introspect", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal("construct owning-client HTTP introspection")
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetBasicAuth(url.QueryEscape(fixture.client.ID), url.QueryEscape(fixture.secret))
		response, err := protocol.Do(request)
		if err != nil {
			t.Fatal("actual owning-client HTTPS introspection")
		}
		const maximumResponseBytes = 16 << 10
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, maximumResponseBytes+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > maximumResponseBytes || response.StatusCode != http.StatusOK ||
			response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatalf("%s owning-client introspection did not return a bounded trusted HTTPS success", token.name)
		}
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Pragma") != "no-cache" || response.Header.Get("Set-Cookie") != "" {
			t.Fatal("owning-client introspection changed protocol response custody")
		}
		var observed struct {
			Active   bool   `json:"active"`
			ClientID string `json:"client_id"`
			Subject  string `json:"sub"`
			Audience string `json:"aud"`
			Issuer   string `json:"iss"`
			Scope    string `json:"scope"`
			Expiry   int64  `json:"exp"`
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &observed) != nil || json.Unmarshal(wire, &fields) != nil || len(fields) != 7 ||
			!observed.Active || observed.ClientID != fixture.client.ID || observed.Subject != string(user) ||
			observed.Audience != fixture.client.Resource || observed.Issuer != origin || observed.Scope != "identity:read" || observed.Expiry <= time.Now().Unix() {
			t.Fatalf("%s HTTP introspection lost the original human, owning client, issuer, resource or safe metadata projection", token.name)
		}
		if token.name == "source" {
			sourceExpiry = observed.Expiry
		} else if observed.Expiry > sourceExpiry {
			t.Fatal("HTTP introspection allowed the human exchange child to outlive its actual source")
		}
	}
}
