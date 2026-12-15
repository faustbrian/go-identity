//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
)

func TestReferencePostgresProviderAccessTokenHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, socialProviderRefresh: "rotation", socialProviderAccessTokenHTTPS: true,
	}, true)
}

// HTTPS must consume its own charged, request-local provider admission. The
// configured direct-native fallback deliberately cannot admit any disclosure.
type referenceDenyDirectProviderAccessTokenRate struct{}

func (referenceDenyDirectProviderAccessTokenRate) AdmitProviderAccessToken(ctx context.Context, _ oauthpg.ProviderAccessTokenRateScope) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return identity.ForbiddenError{}
}

func proveReferenceStoredProviderAccessTokenHTTPS(t *testing.T, ctx context.Context, fixture *referenceProviderRefreshFixture, account identity.AccountID, user identity.UserID, client *http.Client, base, origin string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	if user == "" {
		t.Fatal("missing genuine linked user")
	}
	providerRequests := fixture.requests.Load()
	if providerRequests == 0 || fixture.sends.Load() != 0 {
		t.Fatal("HTTPS setup did not complete the genuine link without refresh")
	}
	const key = "reference-https-stored-access"
	body := func(scopes []string, explicitPolicy bool) []byte {
		t.Helper()
		input := map[string]any{"accountID": account, "scopes": scopes}
		if explicitPolicy {
			input["refresh"] = "stored_only"
		}
		wire, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	post := func(input []byte, cookies []*http.Cookie, csrf string, keys ...string) (int, map[string]json.RawMessage) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/account/access-token", bytes.NewReader(input))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, value := range keys {
			request.Header.Add("Idempotency-Key", value)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("actual HTTPS access-token request", err)
		}
		defer response.Body.Close()
		if response.TLS == nil || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
			t.Fatal("access-token response lost TLS/no-store or changed cookie custody")
		}
		wire, err := io.ReadAll(io.LimitReader(response.Body, 65537))
		defer clear(wire)
		if err != nil || len(wire) > 65536 {
			t.Fatal("access-token response exceeded its bounded wire contract")
		}
		var result map[string]json.RawMessage
		if err := json.Unmarshal(wire, &result); err != nil {
			t.Fatalf("access-token response was not a JSON object: status=%d", response.StatusCode)
		}
		return response.StatusCode, result
	}
	clearResponse := func(body map[string]json.RawMessage) {
		for _, value := range body {
			clear(value)
		}
	}
	expectDenied := func(status int, response map[string]json.RawMessage, expectedStatus int, code string) {
		t.Helper()
		defer clearResponse(response)
		var actual string
		if status != expectedStatus || json.Unmarshal(response["error"], &actual) != nil || actual != code {
			t.Fatalf("ordinary HTTPS negative did not preserve its typed denial: status=%d expected=%d", status, expectedStatus)
		}
		for field := range response {
			if field == "error" {
				continue
			}
			if field != "commandID" || status != http.StatusConflict {
				t.Fatal("denied HTTPS request disclosed fields outside its error contract")
			}
			var command string
			if json.Unmarshal(response[field], &command) != nil {
				t.Fatal("conflict returned malformed command correlation")
			}
			if _, err := identity.ParseCommandID(command); err != nil {
				t.Fatal("conflict returned malformed command correlation")
			}
		}
	}
	read := func(cookies []*http.Cookie, csrf string) time.Time {
		t.Helper()
		status, response := post(body([]string{"read", "write"}, true), cookies, csrf, key)
		defer clearResponse(response)
		var token, completion string
		var expiresAt time.Time
		var scopes []string
		if status != http.StatusOK || len(response) != 4 || json.Unmarshal(response["accessToken"], &token) != nil || token != "fixture-initial-access" ||
			json.Unmarshal(response["completion"], &completion) != nil || completion != "committed" ||
			json.Unmarshal(response["expiresAt"], &expiresAt) != nil || !time.Now().Before(expiresAt) ||
			json.Unmarshal(response["scopes"], &scopes) != nil || !slices.Equal(scopes, []string{"read", "write"}) {
			t.Fatalf("HTTPS did not return only the original synthetic access value and committed metadata: status=%d", status)
		}
		if _, refresh := response["refreshToken"]; refresh {
			t.Fatal("HTTPS disclosed a refresh token")
		}
		if _, id := response["idToken"]; id {
			t.Fatal("HTTPS disclosed an ID token")
		}
		return expiresAt
	}

	cookies, csrf := fresh()
	if len(cookies) != 1 {
		t.Fatal("missing genuine post-link HTTPS password session")
	}
	explicit := body([]string{"read", "write"}, true)
	status, response := post(explicit, cookies, csrf, key, key)
	expectDenied(status, response, http.StatusBadRequest, "invalid_request")
	status, response = post(explicit, cookies, csrf)
	expectDenied(status, response, http.StatusBadRequest, "invalid_request")
	status, response = post(explicit, cookies, "", key)
	expectDenied(status, response, http.StatusForbidden, "denied")
	status, response = post(body([]string{"read", "write"}, false), cookies, csrf, key)
	expectDenied(status, response, http.StatusBadRequest, "invalid_request")

	started := time.Now()
	expiresAt := read(cookies, csrf)
	if !expiresAt.Before(started.Add(601 * time.Second)) {
		t.Fatal("HTTPS renewed the stored provider expiry")
	}
	firstCookie := cookies[0].Value
	cookies, csrf = fresh()
	if len(cookies) != 1 || cookies[0].Value == firstCookie {
		t.Fatal("HTTPS replay did not use a genuinely fresh same-owner session")
	}
	if !read(cookies, csrf).Equal(expiresAt) {
		t.Fatal("same-key HTTPS replay changed the original stored expiry")
	}
	status, response = post(body([]string{"read"}, true), cookies, csrf, key)
	expectDenied(status, response, http.StatusConflict, "conflict")
	if fixture.requests.Load() != providerRequests || fixture.sends.Load() != 0 {
		t.Fatal("HTTPS read, replay or denial contacted the provider")
	}
}
