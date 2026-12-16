//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

type referenceOIDCClientDeleteWitness struct{ selected bool }

func TestReferencePostgresManagedOIDCClientDeleteHTTPS(t *testing.T) {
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
						oauthOIDCClientDelete: &referenceOIDCClientDeleteWitness{selected: selected},
					})
				})
			}
		})
	}
}

func (w *referenceOIDCClientDeleteWitness) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string, readClient func(context.Context, string) (oauth.Client, error), invalidateSession func()) {
	t.Helper()
	var credential *http.Cookie
	for _, cookie := range cookies {
		if cookie == nil || cookie.Name != "__Host-session" {
			continue
		}
		if credential != nil || cookie.Value == "" || !cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" {
			t.Fatal("deletion requires the original host-only password-session cookie")
		}
		credential = cookie
	}
	if credential == nil || client == nil || readClient == nil || invalidateSession == nil {
		t.Fatal("deletion lacks its original password browser or native observation/lifecycle seam")
	}
	var admin referenceOIDCTrialAdministration
	var protocol oauth.Config
	public := c.OAuthPublicOIDC != nil
	var err error
	if public {
		admin, err = features.OAuthPublicOIDCAdministration()
		protocol = c.OAuthPublicOIDC.Protocol
	} else if c.OAuthConfidentialOIDC != nil {
		admin, err = features.OAuthConfidentialOIDCAdministration()
		protocol = c.OAuthConfidentialOIDC.Protocol
	}
	if err != nil || admin == nil || protocol.ManagedClients == nil {
		t.Fatal("deletion lacks the existing native managed-client owner")
	}
	forbidden := []string{credential.Value, wireCSRF}
	var registrations []oauth.Client
	for _, label := range []string{"target", "other-live-client"} {
		keyWire := "reference-managed-client-delete-create-" + label
		key, err := identity.NewIdempotencyKey([]byte(keyWire))
		if err != nil {
			t.Fatal("construct distinct native registration command")
		}
		csrf, err := session.ParseCSRFToken(wireCSRF)
		if err != nil {
			t.Fatal("registration requires the original password synchronizer")
		}
		created, err := admin.CreateClient(ctx, oauth.ClientManagementRequest{
			Owner: protocol.ManagedClients.Owner, TenantID: otpTenant, Public: public,
			Session: auth.NewBearerCredential(credential.Value), CSRF: csrf,
			Origin: origin, Network: "127.0.0.1", RequestKey: key,
			Redirects: []string{referenceOIDCRedirect}, Scopes: []string{"openid"}, PostLogoutRedirects: []string{},
		})
		if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Completion.Replayed || created.Client.Version != 1 || created.Client.Owner != protocol.ManagedClients.Owner || created.Client.Public != public || !strings.HasPrefix(created.Client.ID, oauth.ManagedClientPrefix) {
			t.Fatal("genuine native managed registration did not commit")
		}
		if public {
			if created.Secret != (oauth.Token{}) || created.Client.AuthenticationMethod != "none" {
				t.Fatal("public registration acquired confidential credentials")
			}
		} else {
			secret, err := created.Secret.Reveal()
			if err != nil || secret == "" || created.Client.AuthenticationMethod != "client_secret_basic" {
				t.Fatal("managed Basic registration omitted its sole secret reveal")
			}
			forbidden = append(forbidden, secret)
		}
		registrations = append(registrations, created.Client)
		forbidden = append(forbidden, keyWire)
	}
	target, other := registrations[0], registrations[1]
	if target.ID == other.ID {
		t.Fatal("distinct registrations reused the same managed client")
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	stage := "initial_registration"
	call := func(method, path, key string, body []byte, status int, checkJSON bool) map[string]json.RawMessage {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal("construct genuine managed-client HTTPS request")
		}
		request.AddCookie(credential)
		if method == http.MethodPost {
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-CSRF-Token", wireCSRF)
			request.Header.Set("Idempotency-Key", key)
		}
		response, err := browser.Do(request)
		if err != nil {
			t.Fatal("managed-client HTTPS transport failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.StatusCode != status || readErr != nil || closeErr != nil || len(wire) > 16384 {
			t.Fatalf("%s: %s %s: got status %d; want %d with bounded complete output", stage, method, request.URL.Path, response.StatusCode, status)
		}
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("managed-client request did not use verified HTTPS")
		}
		h := response.Header
		if len(h.Values("Set-Cookie")) != 0 || h.Get("X-CSRF-Token") != "" || h.Get("Authorization") != "" || h.Get("Location") != "" {
			t.Fatal("managed-client response changed original custody or redirected")
		}
		headers, err := json.Marshal(h)
		if err != nil {
			t.Fatal("inspect bounded response headers")
		}
		for _, secret := range forbidden {
			if bytes.Contains(wire, []byte(secret)) || bytes.Contains(headers, []byte(secret)) {
				t.Fatal("managed-client response disclosed credentials or command custody")
			}
		}
		if !checkJSON {
			return nil
		}
		if h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("managed-client response lost its no-store JSON contract")
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &fields) != nil || fields == nil {
			t.Fatal("managed-client response is not a JSON object")
		}
		return fields
	}
	assertError := func(fields map[string]json.RawMessage, want string) {
		t.Helper()
		var code string
		if len(fields) != 1 || json.Unmarshal(fields["error"], &code) != nil || code != want {
			t.Fatal("managed-client denial exceeded its closed error projection")
		}
	}
	metadata := func(c oauth.Client, live bool) {
		t.Helper()
		// The fixture supplies the real native Store.CurrentClient on its
		// existing primary, not another selected HTTP profile or a fake store.
		current, err := readClient(ctx, c.ID)
		if !live {
			if !errors.Is(err, oauth.ErrInvalidClient) || !reflect.DeepEqual(current, oauth.Client{}) {
				t.Fatal("deleted exact registration retained native current metadata")
			}
			return
		}
		if err != nil || !reflect.DeepEqual(current, c) {
			t.Fatal("exact other live registration changed native metadata")
		}
	}
	challenge, err := oauth.S256Challenge(strings.Repeat("d", 43))
	if err != nil {
		t.Fatal("construct genuine S256 authorization request")
	}
	authorize := func(c oauth.Client, live bool) {
		t.Helper()
		query := url.Values{"response_type": {"code"}, "scope": {"openid"}, "client_id": {c.ID}, "redirect_uri": {referenceOIDCRedirect},
			"resource": {protocol.Resource}, "state": {"reference-client-delete"}, "nonce": {"reference-client-delete-nonce"},
			"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "prompt": {"consent"}}
		status := http.StatusBadRequest
		if live {
			status = http.StatusOK
		}
		fields := call(http.MethodGet, "/oauth2/authorize?"+query.Encode(), "", nil, status, live)
		if live {
			var outcome, continuation string
			if json.Unmarshal(fields["outcome"], &outcome) != nil || outcome != "consent_required" || json.Unmarshal(fields["continuation"], &continuation) != nil || continuation == "" {
				t.Fatal("live managed client did not reach native consent authorization")
			}
		}
	}
	post := func(c oauth.Client, version uint64, key string, status int) map[string]json.RawMessage {
		t.Helper()
		body, err := json.Marshal(map[string]any{"clientID": c.ID, "version": version})
		if err != nil {
			t.Fatal("encode exact native client/version deletion selector")
		}
		forbidden = append(forbidden, key)
		return call(http.MethodPost, "/v1/oauth-server/client-delete", key, body, status, w.selected)
	}
	metadata(target, true)
	metadata(other, true)
	authorize(target, true)
	authorize(other, true)
	key := "reference-managed-client-delete-original"
	if !w.selected {
		stage = "default_absent"
		post(target, target.Version, key, http.StatusNotFound)
		metadata(target, true)
		metadata(other, true)
		authorize(target, true)
		return
	}
	stage = "wrong_version"
	assertError(post(target, target.Version+1, "reference-managed-client-delete-wrong-version", http.StatusForbidden), "authorization_denied")
	metadata(target, true)
	metadata(other, true)
	authorize(target, true)
	var original identity.CommandID
	for attempt := range 2 {
		stage = "original_deletion"
		if attempt > 0 {
			stage = "original_replay"
		}
		fields := post(target, target.Version, key, http.StatusOK)
		var completionFields map[string]json.RawMessage
		var completion struct {
			Outcome   string             `json:"outcome"`
			CommandID identity.CommandID `json:"commandID"`
			Replayed  bool               `json:"replayed"`
		}
		if len(fields) != 2 || string(fields["deleted"]) != "true" || json.Unmarshal(fields["completion"], &completionFields) != nil || len(completionFields) != 3 || json.Unmarshal(fields["completion"], &completion) != nil || completion.Outcome != "committed" || completion.CommandID == "" || completion.Replayed != (attempt > 0) {
			t.Fatal("deletion lost its exact closed native committed completion")
		}
		if attempt == 0 {
			original = completion.CommandID
		} else if completion.CommandID != original {
			t.Fatal("same-key retry allocated another deletion command")
		}
		metadata(target, false)
		metadata(other, true)
		authorize(target, false)
		authorize(other, true)
	}
	// An original key cannot be retargeted to the other live registration.
	stage = "retarget_conflict"
	assertError(post(other, other.Version, key, http.StatusConflict), "conflict")
	metadata(other, true)
	authorize(other, true)
	// This real signout must revoke the original session while preserving
	// management permission, so denial is attributable to inactive custody.
	invalidateSession()
	stage = "signed_out_original"
	assertError(post(target, target.Version, key, http.StatusForbidden), "authorization_denied")
	stage = "signed_out_other"
	assertError(post(other, other.Version, "reference-managed-client-delete-after-signout", http.StatusForbidden), "authorization_denied")
	metadata(target, false)
	metadata(other, true)
}
