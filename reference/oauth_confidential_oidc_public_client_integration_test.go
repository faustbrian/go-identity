//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestReferencePostgresManagedOIDCAuthenticatedPublicClientReadHTTPS(t *testing.T) {
	for _, profile := range []struct {
		name   string
		public bool
	}{{name: "managed_basic"}, {name: "managed_public", public: true}} {
		t.Run(profile.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, oauthOIDCAuthenticatedPublicClient: true, oauthPublicOIDC: profile.public,
			})
		})
	}
}

func proveReferenceOIDCPublicClientRead(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, certificate *x509.Certificate, origin string, cookies []*http.Cookie, wireCSRF string, dropManager func()) {
	t.Helper()
	var credential *http.Cookie
	for _, cookie := range cookies {
		if cookie == nil || cookie.Name != "__Host-session" {
			continue
		}
		if credential != nil || cookie.Value == "" || !cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" {
			t.Fatal("public metadata read requires the original host-only session cookie")
		}
		credential = cookie
	}
	if credential == nil || client == nil {
		t.Fatal("test lacks the original session or HTTPS client")
	}
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal("native registration needs the original session synchronizer")
	}
	var admin referenceOIDCTrialAdministration
	var protocol oauth.Config
	public := c.OAuthPublicOIDC != nil
	if public {
		admin, err = features.OAuthPublicOIDCAdministration()
		protocol = c.OAuthPublicOIDC.Protocol
	} else if c.OAuthConfidentialOIDC != nil {
		admin, err = features.OAuthConfidentialOIDCAdministration()
		protocol = c.OAuthConfidentialOIDC.Protocol
	}
	if err != nil || admin == nil || protocol.ManagedClients == nil {
		t.Fatal("native managed-client registration unavailable")
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-authenticated-public-client-read-original"))
	if err != nil {
		t.Fatal("construct native registration command key")
	}
	created, err := admin.CreateClient(ctx, oauth.ClientManagementRequest{
		Owner: protocol.ManagedClients.Owner, TenantID: otpTenant, Public: public,
		Session: auth.NewBearerCredential(credential.Value), CSRF: csrf,
		Origin: origin, Network: "127.0.0.1", RequestKey: key,
		Redirects: []string{referenceOIDCRedirect}, Scopes: []string{"openid"},
	})
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Client.ID == "" || created.Client.Public != public {
		t.Fatal("genuine managed registration did not commit with the configured class")
	}
	forbiddenValues := []string{credential.Value, wireCSRF}
	if public {
		if created.Secret != (oauth.Token{}) || created.Client.AuthenticationMethod != "none" {
			t.Fatal("genuine public client must not have a client secret")
		}
	} else {
		secret, err := created.Secret.Reveal()
		if err != nil || secret == "" || created.Client.AuthenticationMethod != "client_secret_basic" {
			t.Fatal("genuine managed Basic registration lacks the redaction control")
		}
		forbiddenValues = append(forbiddenValues, secret)
	}
	dropManager()

	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	read := func(id string, cookie *http.Cookie, status int) map[string]any {
		t.Helper()
		path := "/v1/oauth-server/client-get-public?" + url.Values{"clientID": {id}}.Encode()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
		if err != nil {
			t.Fatal("construct local authenticated public-client read")
		}
		if cookie != nil {
			request.AddCookie(cookie)
		}
		response, err := browser.Do(request)
		if err != nil {
			t.Fatal("local authenticated public-client read failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if response.StatusCode != status || readErr != nil || closeErr != nil || len(wire) > 4096 {
			t.Fatalf("public-client read status is %d; want %d with bounded complete output", response.StatusCode, status)
		}
		h := response.Header
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" || len(h.Values("Set-Cookie")) != 0 || h.Get("X-CSRF-Token") != "" || h.Get("Authorization") != "" || h.Get("Location") != "" {
			t.Fatal("public-client response violated HTTPS, cache or cookie custody")
		}
		header, err := json.Marshal(h)
		if err != nil {
			t.Fatal("inspect bounded public-client response headers")
		}
		for _, forbidden := range forbiddenValues {
			if bytes.Contains(wire, []byte(forbidden)) || bytes.Contains(header, []byte(forbidden)) {
				t.Fatal("public metadata exposed private credential material")
			}
		}
		var value map[string]any
		if json.Unmarshal(wire, &value) != nil || value == nil {
			t.Fatal("public-client read did not return a bounded JSON object")
		}
		return value
	}
	want := map[string]any{"client": map[string]any{"client_id": created.Client.ID, "public": public}}
	if got := read(created.Client.ID, credential, http.StatusOK); !reflect.DeepEqual(got, want) {
		t.Fatal("ordinary current session did not receive the exact two-field public projection")
	}
	unknown := oauth.ManagedClientPrefix + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	if created.Client.ID == unknown {
		t.Fatal("unknown native ID coincides with genuine registration")
	}
	if got := read(unknown, credential, http.StatusNotFound); !reflect.DeepEqual(got, map[string]any{"error": "not_found"}) {
		t.Fatal("unknown registration returned an unexpected representation")
	}
	if got := read(created.Client.ID, nil, http.StatusForbidden); !reflect.DeepEqual(got, map[string]any{"error": "authorization_denied"}) {
		t.Fatal("prelogin caller did not receive the expected bounded denial")
	}
	assertExternalOAuthClientPublicRead(t, ctx, certificate, origin, credential, created.Client.ID, public)
}
