package identitytest_test

import (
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
)

func TestReferenceProviderDiscoveryLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PROVIDER_DISCOVERY_STDIN") != "1" {
		t.Skip("no isolated Reference public provider discovery fixture supplied")
	}
	var fixture struct{ Origin, Certificate string }
	const inputLimit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	if err != nil || len(wire) > inputLimit || json.Unmarshal(wire, &fixture) != nil {
		t.Fatal("invalid private public-provider fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid public-provider loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	read := func(cursor, id, name string, continued bool) string {
		t.Helper()
		response, err := identitytest.IdentitytestProviderDiscovery(t, ctx, identitytest.ProviderDiscoveryRequest{
			Client: client, Origin: origin.String(), Limit: 1, Cursor: cursor,
		})
		if err != nil || response == nil || response.Body == nil {
			t.Fatal("native public-provider request failed")
		}
		defer response.Body.Close()
		query := url.Values{"limit": {"1"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		request := response.Request
		if response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+"/v1/oauth/provider-list?"+query.Encode() ||
			request.Method != http.MethodGet || request.ContentLength != 0 || request.Body != nil && request.Body != http.NoBody ||
			len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 || request.GetBody != nil || len(request.Cookies()) != 0 ||
			response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("Location")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatal("public-provider request lost verified anonymous bodyless wire custody")
		}
		for _, header := range []string{"Authorization", "Cookie", "Origin", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("public-provider request introduced credentials or mutation metadata")
			}
		}
		var body map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &body) != nil || body == nil {
			t.Fatal("public-provider response did not preserve bounded native JSON")
		}
		var page []map[string]json.RawMessage
		if json.Unmarshal(body["page"], &page) != nil || len(page) != 1 || len(page[0]) != 3 {
			t.Fatal("public-provider response changed its selected safe projection")
		}
		var actualID, displayName string
		var modes []string
		if json.Unmarshal(page[0]["id"], &actualID) != nil || actualID != id ||
			json.Unmarshal(page[0]["displayName"], &displayName) != nil || displayName != name ||
			json.Unmarshal(page[0]["supportedModes"], &modes) != nil || len(modes) != 1 || modes[0] != "authorization_code" {
			t.Fatal("public-provider response omitted actual configured identity or mode")
		}
		var next string
		if continued {
			if len(body) != 2 || json.Unmarshal(body["nextCursor"], &next) != nil || next == "" {
				t.Fatal("public-provider first page omitted native continuation")
			}
		} else if len(body) != 1 {
			t.Fatal("public-provider terminal page did not exhaust the genuine catalog")
		}
		for _, value := range body {
			for _, hidden := range []string{"configured-discovery-client", "test-only-discovery-secret", "https://", "CursorKey", "issuer", "user:email"} {
				if strings.Contains(string(value), hidden) {
					t.Fatal("public-provider response disclosed private configuration")
				}
			}
		}
		return next
	}
	next := read("", "github", "GitHub", true)
	read(next, "gitlab", "GitLab", false)
	t.Log("identitytest provider discovery verified")
}
