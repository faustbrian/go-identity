//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestReferencePostgresManagedConfidentialOIDCClientReadsHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthConfidentialOIDCClientReads: true,
	})
}

func proveReferenceOIDCClientReads(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string, withdrawReadAuthority func()) {
	t.Helper()
	issuer, err := url.Parse(origin)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.Path != "" || issuer.RawQuery != "" || issuer.Fragment != "" {
		t.Fatal("client reads require the existing fixed HTTPS issuer")
	}
	var credential *http.Cookie
	for _, cookie := range cookies {
		if cookie == nil || cookie.Name != "__Host-session" {
			continue
		}
		if credential != nil || cookie.Value == "" || !cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" {
			t.Fatal("client reads require the original ordinary password-session cookie")
		}
		credential = cookie
	}
	if credential == nil || client == nil || c.OAuthConfidentialOIDC == nil {
		t.Fatal("client reads lack their original password session or selected managed issuer")
	}
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal("managed registration requires the original password synchronizer")
	}
	admin, err := features.OAuthConfidentialOIDCAdministration()
	if err != nil {
		t.Fatal("selected native managed-client administration unavailable")
	}
	policy := c.OAuthConfidentialOIDC.Protocol.ManagedClients
	if policy == nil {
		t.Fatal("managed-client policy absent")
	}
	var clients []oauth.Client
	secrets := []string{credential.Value, wireCSRF}
	for _, label := range []string{"first-client", "second-client"} {
		key, err := identity.NewIdempotencyKey([]byte("reference-private-client-read-" + label))
		if err != nil {
			t.Fatal("construct distinct native registration command")
		}
		created, err := admin.CreateClient(ctx, oauth.ClientManagementRequest{
			Owner: policy.Owner, TenantID: otpTenant,
			Session: auth.NewBearerCredential(credential.Value), CSRF: csrf,
			Origin: origin, Network: "127.0.0.1", RequestKey: key,
			Redirects: []string{referenceOIDCRedirect}, Scopes: []string{"openid"},
		})
		if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Client.Public || created.Client.AuthenticationMethod != "client_secret_basic" || !strings.HasPrefix(created.Client.ID, oauth.ManagedClientPrefix) || created.Client.Version == 0 {
			t.Fatal("genuine managed Basic registration did not commit")
		}
		secret, err := created.Secret.Reveal()
		if err != nil || secret == "" {
			t.Fatal("managed Basic registration did not supply its reveal-once secret")
		}
		clients = append(clients, created.Client)
		secrets = append(secrets, secret)
	}
	if clients[0].ID == clients[1].ID {
		t.Fatal("distinct registration commands reused a managed-client identity")
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].ID < clients[j].ID })

	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	read := func(path string, cookie *http.Cookie, want int) map[string]json.RawMessage {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
		if err != nil {
			t.Fatal("construct local private client HTTPS read")
		}
		if cookie != nil {
			request.AddCookie(cookie)
		}
		response, err := browser.Do(request)
		if err != nil {
			t.Fatal("local private client HTTPS read failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.StatusCode != want || readErr != nil || closeErr != nil || len(wire) > 16384 {
			t.Fatalf("GET %s: got status %d; want %d with a bounded complete response", request.URL.Path, response.StatusCode, want)
		}
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Authorization") != "" || response.Header.Get("WWW-Authenticate") != "" || response.Header.Get("Location") != "" {
			t.Fatal("private client read violated verified TLS or no-store credential-free JSON custody")
		}
		headerWire, err := json.Marshal(response.Header)
		if err != nil {
			t.Fatal("inspect bounded private read response headers")
		}
		for _, secret := range secrets {
			if bytes.Contains(wire, []byte(secret)) || bytes.Contains(headerWire, []byte(secret)) {
				t.Fatal("private client read disclosed credential or reveal-once client secret")
			}
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &fields) != nil || fields == nil {
			t.Fatal("private client read did not return a JSON object")
		}
		return fields
	}
	expectedProjection := func(c oauth.Client) map[string]any {
		return map[string]any{
			"id": c.ID, "owner": map[string]any{"platformID": policy.Owner.PlatformID()}, "version": float64(c.Version),
			"public": false, "authenticationMethod": "client_secret_basic", "resource": c.Resource,
			"deviceAuthorization": false, "humanCodeExchange": false, "apiKeyExchange": false,
			"redirects": []any{referenceOIDCRedirect}, "scopes": []any{"openid"}, "postLogoutRedirects": []any{},
		}
	}
	assertProjection := func(wire json.RawMessage, c oauth.Client) {
		t.Helper()
		var got map[string]any
		if json.Unmarshal(wire, &got) != nil || !reflect.DeepEqual(got, expectedProjection(c)) {
			t.Fatal("private client metadata changed its exact closed owner projection")
		}
	}
	listPath := func(cursor string) string {
		query := url.Values{"limit": {"1"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		return "/v1/oauth-server/client-list?" + query.Encode()
	}
	getPath := func(id string) string {
		return "/v1/oauth-server/client-get?" + url.Values{"clientID": {id}}.Encode()
	}

	cursor := ""
	for index, expected := range clients {
		fields := read(listPath(cursor), credential, http.StatusOK)
		var page []json.RawMessage
		if fields["page"] == nil || json.Unmarshal(fields["page"], &page) != nil || len(page) != 1 {
			t.Fatal("private client limit=1 did not return one genuine managed registration")
		}
		assertProjection(page[0], expected)
		if index == 0 {
			if len(fields) != 2 || json.Unmarshal(fields["nextCursor"], &cursor) != nil || cursor == "" {
				t.Fatal("private client keyset page omitted its native opaque continuation")
			}
		} else if len(fields) != 1 || fields["nextCursor"] != nil {
			t.Fatal("private client terminal page exposed an extra registration or continuation")
		}
		fields = read(getPath(expected.ID), credential, http.StatusOK)
		if len(fields) != 1 || fields["client"] == nil {
			t.Fatal("private client point read changed its closed envelope")
		}
		assertProjection(fields["client"], expected)
	}
	assertError := func(fields map[string]json.RawMessage, want string) {
		t.Helper()
		var code string
		if len(fields) != 1 || json.Unmarshal(fields["error"], &code) != nil || code != want {
			t.Fatal("private client read did not return only its standard denial")
		}
	}
	paths := []string{getPath(clients[0].ID), listPath("")}
	for _, path := range paths {
		assertError(read(path, nil, http.StatusForbidden), "authorization_denied")
		assertError(read(path+"&owner=foreign", credential, http.StatusBadRequest), "invalid_request")
	}
	withdrawReadAuthority()
	for _, path := range paths {
		assertError(read(path, credential, http.StatusForbidden), "authorization_denied")
	}
}
