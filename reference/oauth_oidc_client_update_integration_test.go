//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

const referenceOIDCReplacementRedirect = "https://rp.example/replaced-callback"

type referenceOIDCClientUpdateWitness struct{ selected, email bool }

func TestReferencePostgresManagedOIDCClientUpdateHTTPS(t *testing.T) {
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
						oauthOIDCClientUpdate: &referenceOIDCClientUpdateWitness{selected: selected},
					})
				})
			}
		})
	}
}

func (w *referenceOIDCClientUpdateWitness) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	var policy *oauth.ManagedClientPolicy
	if c.OAuthPublicOIDC != nil {
		policy = c.OAuthPublicOIDC.Protocol.ManagedClients
	} else if c.OAuthConfidentialOIDC != nil {
		policy = c.OAuthConfidentialOIDC.Protocol.ManagedClients
	}
	if policy == nil {
		t.Fatal("replacement requires the existing selected native managed issuer")
	}
	if c.OAuthPublicOIDC != nil {
		policy.PublicOIDCUpdates = w.selected
	} else {
		policy.ConfidentialOIDCUpdates = w.selected
		policy.ConfidentialOIDCClaimsUpdates = w.selected && w.email
	}
	policy.Redirects = []string{referenceOIDCRedirect, referenceOIDCReplacementRedirect}
}

// The update selector owns HTTPS routes. Its native-only companion proves the
// underlying ordinary issuer without changing the selected HTTPS graph's policy.
func referenceOIDCClientUpdateNativeBaseline(c reference.StoreConfiguration) reference.StoreConfiguration {
	if c.OAuthConfidentialOIDC != nil {
		issuer := *c.OAuthConfidentialOIDC
		if issuer.Protocol.ManagedClients != nil {
			policy := *issuer.Protocol.ManagedClients
			policy.ConfidentialOIDCUpdates = false
			policy.ConfidentialOIDCClaimsUpdates = false
			issuer.Protocol.ManagedClients = &policy
		}
		c.OAuthConfidentialOIDC = &issuer
	}
	if c.OAuthPublicOIDC != nil {
		issuer := *c.OAuthPublicOIDC
		if issuer.Protocol.ManagedClients != nil {
			policy := *issuer.Protocol.ManagedClients
			policy.PublicOIDCUpdates = false
			issuer.Protocol.ManagedClients = &policy
		}
		c.OAuthPublicOIDC = &issuer
	}
	return c
}

func (w *referenceOIDCClientUpdateWitness) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string, currentClient func(context.Context, string) (oauth.Client, error), assertEffects func(string, int), dropManager func()) {
	t.Helper()
	var credential *http.Cookie
	for _, cookie := range cookies {
		if cookie == nil || cookie.Name != "__Host-session" {
			continue
		}
		if credential != nil || cookie.Value == "" || !cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" {
			t.Fatal("replacement requires the original ordinary host-only password-session cookie")
		}
		credential = cookie
	}
	if credential == nil || client == nil || currentClient == nil || assertEffects == nil || dropManager == nil {
		t.Fatal("replacement lacks its genuine password browser or native observation")
	}
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal("replacement requires the original password synchronizer")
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
		t.Fatal("replacement lacks its existing native managed-client owner")
	}
	key := func(wire string) identity.IdempotencyKey {
		t.Helper()
		value, err := identity.NewIdempotencyKey([]byte(wire))
		if err != nil {
			t.Fatal("construct original stable management key")
		}
		return value
	}
	initialScopes := []string{"openid"}
	if w.email {
		initialScopes = []string{"email", "openid"}
	}
	created, err := admin.CreateClient(ctx, oauth.ClientManagementRequest{
		Owner: protocol.ManagedClients.Owner, TenantID: otpTenant, Public: public,
		Session: auth.NewBearerCredential(credential.Value), CSRF: csrf,
		Origin: origin, Network: "127.0.0.1", RequestKey: key("reference-client-update-registration"),
		Redirects: []string{referenceOIDCRedirect, referenceOIDCReplacementRedirect}, Scopes: initialScopes, PostLogoutRedirects: []string{},
	})
	method := "client_secret_basic"
	if public {
		method = "none"
	}
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Completion.Replayed || created.Completion.CommandID == "" || !strings.HasPrefix(created.Client.ID, oauth.ManagedClientPrefix) || created.Client.Version != 1 || created.Client.Owner != protocol.ManagedClients.Owner || created.Client.Public != public || created.Client.AuthenticationMethod != method || created.Client.Resource != protocol.Resource || created.Client.DeviceAuthorization || created.Client.SubjectRegistration != nil || created.Client.Workload != nil {
		t.Fatal("replacement fixture did not create an eligible genuine managed OIDC client")
	}
	if !slices.Equal(created.Client.Redirects, []string{referenceOIDCRedirect, referenceOIDCReplacementRedirect}) || !slices.Equal(created.Client.Scopes, initialScopes) || len(created.Client.PostLogoutRedirects) != 0 || created.Client.HumanCodeExchange || created.Client.APIKeyExchange {
		t.Fatal("native registration did not preserve the exact selected M30 metadata")
	}
	forbidden := []string{credential.Value, wireCSRF, "reference-client-update-registration"}
	if public {
		if created.Secret != (oauth.Token{}) {
			t.Fatal("public registration acquired secret custody")
		}
	} else {
		secret, err := created.Secret.Reveal()
		if err != nil || secret == "" {
			t.Fatal("genuine Basic registration omitted reveal-once secret custody")
		}
		forbidden = append(forbidden, secret)
	}
	assertCurrent := func(expected oauth.Client) {
		t.Helper()
		got, err := currentClient(ctx, created.Client.ID)
		if err != nil || got.ID != expected.ID || got.Owner != expected.Owner || got.Version != expected.Version || got.Public != expected.Public || got.AuthenticationMethod != expected.AuthenticationMethod || got.Resource != expected.Resource || got.DeviceAuthorization != expected.DeviceAuthorization || got.HumanCodeExchange != expected.HumanCodeExchange || got.APIKeyExchange != expected.APIKeyExchange || got.SubjectRegistration != nil || got.Workload != nil || !slices.Equal(got.Redirects, expected.Redirects) || !slices.Equal(got.Scopes, expected.Scopes) || !slices.Equal(got.PostLogoutRedirects, expected.PostLogoutRedirects) {
			t.Fatal("actual native current metadata/version differs from the committed replacement")
		}
	}
	assertCurrent(created.Client)
	assertEffects(created.Client.ID, 0)
	keyWire := "reference-managed-client-update-original"
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	stage := "default_absent"
	post := func(requestKey string, version uint64, status int) map[string]json.RawMessage {
		t.Helper()
		forbidden = append(forbidden, requestKey)
		body, err := json.Marshal(map[string]any{
			"clientID": created.Client.ID, "version": version, "public": public,
			"redirects": []string{referenceOIDCReplacementRedirect}, "scopes": []string{"openid"}, "postLogoutRedirects": []string{},
		})
		if err != nil {
			t.Fatal("encode complete metadata replacement")
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/v1/oauth-server/client-update", bytes.NewReader(body))
		if err != nil {
			t.Fatal("construct genuine client replacement HTTPS request")
		}
		request.AddCookie(credential)
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", wireCSRF)
		request.Header.Set("Idempotency-Key", requestKey)
		response, err := browser.Do(request)
		if err != nil {
			t.Fatal("client replacement HTTPS transport failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.StatusCode != status || readErr != nil || closeErr != nil || len(wire) > 16384 {
			t.Fatalf("%s: replacement status %d; want %d with bounded complete output", stage, response.StatusCode, status)
		}
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("replacement did not use verified HTTPS")
		}
		h := response.Header
		if w.selected && (h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" || len(h.Values("Set-Cookie")) != 0 || h.Get("X-CSRF-Token") != "" || h.Get("Authorization") != "" || h.Get("WWW-Authenticate") != "" || h.Get("Location") != "") {
			t.Fatal("replacement violated credential-free no-store JSON custody")
		}
		headers, err := json.Marshal(h)
		if err != nil {
			t.Fatal("inspect bounded replacement response headers")
		}
		for _, value := range forbidden {
			if bytes.Contains(wire, []byte(value)) || bytes.Contains(headers, []byte(value)) {
				t.Fatal("replacement disclosed a credential, client secret or original command key")
			}
		}
		if !w.selected {
			return nil
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &fields) != nil || fields == nil {
			t.Fatal("replacement did not return a JSON object")
		}
		return fields
	}
	if !w.selected {
		post(keyWire, 1, http.StatusNotFound)
		assertCurrent(created.Client)
		assertEffects(created.Client.ID, 0)
		return
	}
	assertDenied := func(fields map[string]json.RawMessage) {
		t.Helper()
		var code string
		if len(fields) != 1 || json.Unmarshal(fields["error"], &code) != nil || code != "authorization_denied" {
			t.Fatal("replacement denial disclosed data or acknowledged a mutation")
		}
	}
	stage = "wrong_version"
	assertDenied(post("reference-client-update-wrong-version", 2, http.StatusForbidden))
	assertCurrent(created.Client)
	assertEffects(created.Client.ID, 0)

	wantClient := map[string]any{
		"id": created.Client.ID, "owner": map[string]any{"platformID": protocol.ManagedClients.Owner.PlatformID()}, "version": float64(2),
		"public": public, "authenticationMethod": method, "resource": protocol.Resource,
		"deviceAuthorization": false, "humanCodeExchange": false, "apiKeyExchange": false,
		"redirects": []any{referenceOIDCReplacementRedirect}, "scopes": []any{"openid"}, "postLogoutRedirects": []any{},
	}
	assertResult := func(fields map[string]json.RawMessage, replayed bool, original identity.CommandID) identity.CommandID {
		t.Helper()
		var gotClient map[string]any
		var completion map[string]json.RawMessage
		if len(fields) != 2 || json.Unmarshal(fields["client"], &gotClient) != nil || !reflect.DeepEqual(gotClient, wantClient) || json.Unmarshal(fields["completion"], &completion) != nil || len(completion) != 3 {
			t.Fatal("replacement lost its exact closed metadata/completion projection or disclosed a secret")
		}
		var outcome string
		var command identity.CommandID
		var retry bool
		if json.Unmarshal(completion["outcome"], &outcome) != nil || outcome != "committed" || json.Unmarshal(completion["commandID"], &command) != nil || command == "" || json.Unmarshal(completion["replayed"], &retry) != nil || retry != replayed || original != "" && command != original {
			t.Fatal("replacement lost the original known committed command")
		}
		return command
	}
	stage = "original_replacement"
	original := assertResult(post(keyWire, 1, http.StatusOK), false, "")
	updated := created.Client
	updated.Version = 2
	updated.Redirects = []string{referenceOIDCReplacementRedirect}
	updated.Scopes = []string{"openid"}
	updated.PostLogoutRedirects = []string{}
	assertCurrent(updated)
	assertEffects(created.Client.ID, 1)
	stage = "original_replay"
	assertResult(post(keyWire, 1, http.StatusOK), true, original)
	assertCurrent(updated)
	assertEffects(created.Client.ID, 1)
	stage = "stale_version"
	assertDenied(post("reference-client-update-stale-version", 1, http.StatusForbidden))
	assertCurrent(updated)
	assertEffects(created.Client.ID, 1)

	dropManager()
	stage = "withdrawn_original"
	assertDenied(post(keyWire, 1, http.StatusForbidden))
	stage = "withdrawn_fresh"
	assertDenied(post("reference-client-update-after-withdrawal", 2, http.StatusForbidden))
	assertCurrent(updated)
	assertEffects(created.Client.ID, 1)
}
