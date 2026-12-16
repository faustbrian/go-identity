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
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

func TestReferencePostgresManagedConfidentialOIDCClientRotateSecretHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthOIDCClientRotateSecret: true,
	})
}

func proveReferenceOIDCClientRotateSecret(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string, observer *oauthpg.Store) {
	t.Helper()
	if client == nil || observer == nil || c.OAuthConfidentialOIDC == nil || c.OAuthPublicOIDC != nil {
		t.Fatal("rotation requires the selected confidential issuer and its genuine native observer")
	}
	var credential *http.Cookie
	for _, cookie := range cookies {
		if cookie == nil || cookie.Name != "__Host-session" {
			continue
		}
		if credential != nil || cookie.Value == "" || !cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" {
			t.Fatal("rotation requires the original ordinary host-only password-session cookie")
		}
		credential = cookie
	}
	if credential == nil {
		t.Fatal("rotation lacks the genuine password browser")
	}
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal("rotation requires the original password synchronizer")
	}
	admin, err := features.OAuthConfidentialOIDCAdministration()
	if err != nil {
		t.Fatal("rotation lacks native managed-client administration")
	}
	policy := c.OAuthConfidentialOIDC.Protocol.ManagedClients
	if policy == nil {
		t.Fatal("rotation lacks the selected current platform policy")
	}
	registrationKey, err := identity.NewIdempotencyKey([]byte("reference-client-rotation-registration"))
	if err != nil {
		t.Fatal("construct distinct native registration key")
	}
	created, err := admin.CreateClient(ctx, oauth.ClientManagementRequest{
		Owner: policy.Owner, TenantID: otpTenant,
		Session: auth.NewBearerCredential(credential.Value), CSRF: csrf,
		Origin: origin, Network: "127.0.0.1", RequestKey: registrationKey,
		Redirects: []string{referenceOIDCRedirect}, Scopes: []string{"openid"},
	})
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Completion.Replayed || created.Client.Version != 1 || created.Client.Public || created.Client.AuthenticationMethod != "client_secret_basic" || created.Client.Owner != policy.Owner || !strings.HasPrefix(created.Client.ID, oauth.ManagedClientPrefix) {
		t.Fatal("genuine managed Basic registration did not commit")
	}
	oldSecret, err := created.Secret.Reveal()
	if err != nil || oldSecret == "" {
		t.Fatal("fresh Basic registration omitted its sole secret reveal")
	}
	current, err := observer.CurrentClient(ctx, created.Client.ID)
	if err != nil || !reflect.DeepEqual(current, created.Client) {
		t.Fatal("native observer did not read the genuine committed registration")
	}
	basic := func(secret string) oauth.ClientAuthentication {
		t.Helper()
		request := &http.Request{Header: make(http.Header)}
		request.SetBasicAuth(url.QueryEscape(created.Client.ID), url.QueryEscape(secret))
		credential, err := oauth.ParseClientAuthentication([]string{request.Header.Get("Authorization")})
		if err != nil {
			t.Fatal("construct ordinary native Basic credential")
		}
		return credential
	}
	oldBasic := basic(oldSecret)
	if observer.AuthenticateCurrentClient(ctx, current, oldBasic) != nil {
		t.Fatal("original Basic credential could not authenticate its own current registration")
	}

	const overlap = time.Minute
	const rotationKey = "reference-client-rotation-original"
	body, err := json.Marshal(map[string]any{
		"clientID": created.Client.ID, "version": created.Client.Version,
		"overlapMicroseconds": uint64(overlap / time.Microsecond),
	})
	if err != nil {
		t.Fatal("encode explicit native rotation overlap and original version")
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	external := startReferenceOAuthClientSecretRotationToolkit(t, ctx, client, origin, cookies, wireCSRF, rotationKey, created.Client.ID, created.Client.Version, uint64(overlap/time.Microsecond))
	forbidden := []string{credential.Value, wireCSRF, rotationKey, oldSecret}
	post := func(stage string) map[string]json.RawMessage {
		t.Helper()
		var response *http.Response
		if external != nil {
			response = external.post()
		} else {
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/v1/oauth-server/client-rotate-secret", bytes.NewReader(body))
			if err != nil {
				t.Fatal("construct normal client-rotation HTTPS request")
			}
			request.AddCookie(credential)
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-CSRF-Token", wireCSRF)
			request.Header.Set("Idempotency-Key", rotationKey)
			response, err = browser.Do(request)
			if err != nil {
				t.Fatal("normal client-rotation HTTPS transport failed")
			}
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.StatusCode != http.StatusOK || readErr != nil || closeErr != nil || len(wire) > 16384 {
			t.Fatalf("%s: rotation status %d; want 200 with bounded complete output", stage, response.StatusCode)
		}
		h := response.Header
		// Pipe responses carry only native wire data; their verified TLS is
		// asserted on the child's actual HTTPS response, never synthesized here.
		if external == nil && (response.TLS == nil || len(response.TLS.VerifiedChains) == 0) || h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" || h.Get("Pragma") != "no-cache" || h.Get("X-Content-Type-Options") != "nosniff" || len(h.Values("Set-Cookie")) != 0 || h.Get("X-CSRF-Token") != "" || h.Get("Authorization") != "" || h.Get("Location") != "" {
			t.Fatal("rotation lost verified HTTPS or credential-free no-store JSON custody")
		}
		headers, err := json.Marshal(h)
		if err != nil {
			t.Fatal("inspect bounded rotation response headers")
		}
		for _, secret := range forbidden {
			if bytes.Contains(wire, []byte(secret)) || bytes.Contains(headers, []byte(secret)) {
				t.Fatal("rotation disclosed prior credential, command key or repeated successor custody")
			}
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &fields) != nil || fields == nil {
			t.Fatal("rotation did not return a JSON object")
		}
		return fields
	}
	wantClient := map[string]any{
		"id": created.Client.ID, "owner": map[string]any{"platformID": policy.Owner.PlatformID()}, "version": float64(2),
		"public": false, "authenticationMethod": "client_secret_basic", "resource": created.Client.Resource,
		"deviceAuthorization": false, "humanCodeExchange": false, "apiKeyExchange": false,
		"redirects": []any{referenceOIDCRedirect}, "scopes": []any{"openid"}, "postLogoutRedirects": []any{},
	}
	var original identity.CommandID
	var predecessor time.Time
	var successorSecret string
	before := time.Now()
	for attempt := range 2 {
		stage := "original_rotation"
		if attempt > 0 {
			stage = "same_input_recovery"
		}
		fields := post(stage)
		var metadata map[string]any
		var completionFields map[string]json.RawMessage
		var completion struct {
			Outcome   string             `json:"outcome"`
			CommandID identity.CommandID `json:"commandID"`
			Replayed  bool               `json:"replayed"`
		}
		var expires time.Time
		if json.Unmarshal(fields["client"], &metadata) != nil || !reflect.DeepEqual(metadata, wantClient) || json.Unmarshal(fields["completion"], &completionFields) != nil || len(completionFields) != 3 || json.Unmarshal(fields["completion"], &completion) != nil || completion.Outcome != "committed" || completion.CommandID == "" || completion.Replayed != (attempt > 0) || json.Unmarshal(fields["predecessorExpiresAt"], &expires) != nil || expires.IsZero() {
			t.Fatal("rotation lost exact native successor metadata, committed completion or overlap expiry")
		}
		if attempt == 0 {
			if len(fields) != 4 || json.Unmarshal(fields["clientSecret"], &successorSecret) != nil || successorSecret == "" || successorSecret == oldSecret {
				t.Fatal("fresh committed rotation did not reveal one independent successor")
			}
			if !expires.After(before) || expires.Before(before.Add(overlap)) || expires.After(time.Now().Add(overlap)) {
				t.Fatal("rotation did not retain the explicit native predecessor overlap window")
			}
			original, predecessor = completion.CommandID, expires
			forbidden = append(forbidden, successorSecret)
		} else if len(fields) != 3 || fields["clientSecret"] != nil || completion.CommandID != original || !expires.Equal(predecessor) {
			t.Fatal("same-input recovery changed the original command, extended overlap or repeated the secret")
		}
		current, err = observer.CurrentClient(ctx, created.Client.ID)
		wantCurrent := created.Client
		wantCurrent.Version = 2
		if err != nil || !reflect.DeepEqual(current, wantCurrent) {
			t.Fatal("ordinary native read did not retain the exact persisted successor after rotation/recovery")
		}
		newBasic := basic(successorSecret)
		if observer.AuthenticateCurrentClient(ctx, current, newBasic) != nil || observer.AuthenticateCurrentClient(ctx, current, oldBasic) != nil {
			t.Fatal("current successor or immediate predecessor could not authenticate inside the original overlap")
		}
	}
}
