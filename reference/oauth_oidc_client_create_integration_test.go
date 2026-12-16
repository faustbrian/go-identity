//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

type referenceOIDCClientCreateWitness struct{ selected bool }

func TestReferencePostgresManagedOIDCClientCreateHTTPS(t *testing.T) {
	for _, profile := range []struct {
		name   string
		public bool
	}{{name: "managed_basic"}, {name: "managed_public", public: true}} {
		t.Run(profile.name, func(t *testing.T) {
			for _, selected := range []bool{false, true} {
				name := "default_absent"
				if selected {
					name = "selected"
				}
				t.Run(name, func(t *testing.T) {
					proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
						postgresBaseline: true, oauthPublicOIDC: profile.public,
						oauthOIDCClientCreate: &referenceOIDCClientCreateWitness{selected: selected},
					})
				})
			}
		})
	}
}

func (w *referenceOIDCClientCreateWitness) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string, dropManager func()) {
	t.Helper()
	var credential *http.Cookie
	for _, cookie := range cookies {
		if cookie == nil || cookie.Name != "__Host-session" {
			continue
		}
		if credential != nil || cookie.Value == "" || !cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" {
			t.Fatal("creation requires the original host-only password-session cookie")
		}
		credential = cookie
	}
	if credential == nil || client == nil {
		t.Fatal("creation lacks its actual password browser")
	}
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal("creation requires the original password synchronizer")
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
		t.Fatal("creation lacks the existing native managed-client owner")
	}
	keyWire := "reference-managed-client-create-original"
	key, err := identity.NewIdempotencyKey([]byte(keyWire))
	if err != nil {
		t.Fatal("construct original stable creation key")
	}
	input := map[string]any{"public": public, "redirects": []string{referenceOIDCRedirect}, "scopes": []string{"openid"}, "postLogoutRedirects": []string{}}
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal("encode closed creation request")
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	forbidden := []string{credential.Value, wireCSRF, keyWire}
	post := func(requestKey string, status int) map[string]json.RawMessage {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/v1/oauth-server/client-create", bytes.NewReader(body))
		if err != nil {
			t.Fatal("construct genuine client creation HTTPS request")
		}
		request.AddCookie(credential)
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", wireCSRF)
		request.Header.Set("Idempotency-Key", requestKey)
		response, err := browser.Do(request)
		if err != nil {
			t.Fatal("client creation HTTPS transport failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.StatusCode != status || readErr != nil || closeErr != nil || len(wire) > 16384 {
			t.Fatalf("creation status %d; want %d with bounded complete output", response.StatusCode, status)
		}
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("creation did not use verified HTTPS")
		}
		if !w.selected {
			return nil
		}
		h := response.Header
		if h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" || len(h.Values("Set-Cookie")) != 0 || h.Get("X-CSRF-Token") != "" || h.Get("Authorization") != "" || h.Get("Location") != "" {
			t.Fatal("creation violated credential-free no-store JSON custody")
		}
		headers, err := json.Marshal(h)
		if err != nil {
			t.Fatal("inspect bounded response headers")
		}
		for _, value := range forbidden {
			if bytes.Contains(wire, []byte(value)) || bytes.Contains(headers, []byte(value)) {
				t.Fatal("creation disclosed prior credential or original command key")
			}
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &fields) != nil || fields == nil {
			t.Fatal("creation did not return a JSON object")
		}
		return fields
	}
	if !w.selected {
		post(keyWire, http.StatusNotFound)
		return
	}

	fresh := post(keyWire, http.StatusOK)
	var created map[string]any
	if json.Unmarshal(fresh["client"], &created) != nil {
		t.Fatal("creation omitted managed metadata")
	}
	id, _ := created["id"].(string)
	method := "client_secret_basic"
	if public {
		method = "none"
	}
	wantClient := map[string]any{
		"id": id, "owner": map[string]any{"platformID": protocol.ManagedClients.Owner.PlatformID()}, "version": float64(1),
		"public": public, "authenticationMethod": method, "resource": protocol.Resource,
		"deviceAuthorization": false, "humanCodeExchange": false, "apiKeyExchange": false,
		"redirects": []any{referenceOIDCRedirect}, "scopes": []any{"openid"}, "postLogoutRedirects": []any{},
	}
	if !strings.HasPrefix(id, oauth.ManagedClientPrefix) || !reflect.DeepEqual(created, wantClient) {
		t.Fatal("fresh creation lost exact native managed-client metadata")
	}
	var completion struct {
		Outcome   string             `json:"outcome"`
		CommandID identity.CommandID `json:"commandID"`
		Replayed  bool               `json:"replayed"`
	}
	if json.Unmarshal(fresh["completion"], &completion) != nil || completion.Outcome != "committed" || completion.Replayed || completion.CommandID == "" {
		t.Fatal("fresh creation lacks a known committed original command")
	}
	if public {
		if len(fresh) != 2 || fresh["clientSecret"] != nil {
			t.Fatal("public registration returned secret custody")
		}
	} else {
		var secret string
		if len(fresh) != 3 || json.Unmarshal(fresh["clientSecret"], &secret) != nil || secret == "" {
			t.Fatal("fresh confidential registration omitted its sole secret reveal")
		}
		forbidden = append(forbidden, secret)
	}
	retry := post(keyWire, http.StatusOK)
	var retriedClient map[string]any
	var retryCompletion = completion
	if len(retry) != 2 || retry["clientSecret"] != nil || json.Unmarshal(retry["client"], &retriedClient) != nil || !reflect.DeepEqual(retriedClient, created) || json.Unmarshal(retry["completion"], &retryCompletion) != nil || retryCompletion.Outcome != "committed" || !retryCompletion.Replayed || retryCompletion.CommandID != completion.CommandID {
		t.Fatal("identical HTTP retry did not retain the same durable client and command without a secret")
	}

	// The independently invoked public native owner must find the HTTP-created
	// original, not allocate a second client or produce another secret.
	native, err := admin.CreateClient(ctx, oauth.ClientManagementRequest{
		Owner: protocol.ManagedClients.Owner, TenantID: otpTenant, Public: public,
		Session: auth.NewBearerCredential(credential.Value), CSRF: csrf,
		Origin: origin, Network: "127.0.0.1", RequestKey: key,
		Redirects: []string{referenceOIDCRedirect}, Scopes: []string{"openid"}, PostLogoutRedirects: []string{},
	})
	if err != nil || native.Completion.Outcome != identity.CommitOutcomeCommitted || !native.Completion.Replayed || native.Completion.CommandID != completion.CommandID || native.Client.ID != id || native.Client.Version != 1 || native.Client.Owner != protocol.ManagedClients.Owner || native.Client.Public != public || native.Client.AuthenticationMethod != method || native.Secret != (oauth.Token{}) {
		t.Fatal("public native successor did not recover the exact committed HTTP registration without a secret")
	}
	dropManager()
	for _, deniedKey := range []string{keyWire, "reference-managed-client-create-after-withdrawal"} {
		denied := post(deniedKey, http.StatusForbidden)
		var code string
		if len(denied) != 1 || json.Unmarshal(denied["error"], &code) != nil || code != "authorization_denied" {
			t.Fatal("withdrawn manager retained creation or keyed-replay authority")
		}
	}
}
