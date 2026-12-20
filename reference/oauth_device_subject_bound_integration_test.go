//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-oauth-server/device"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	database "github.com/faustbrian/go-postgres"
)

func TestReferencePostgresOAuthDeviceSubjectBoundSessionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthDevice: true, oauthDeviceSubjectBound: true,
	})
}

func proveReferenceDeviceSubjectBoundSessionHTTPS(t *testing.T, ctx context.Context, features reference.FeatureSet, pool *database.Pool, user identity.UserID, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	if len(cookies) != 1 || cookies[0] == nil || cookies[0].Value == "" || len(csrf) != 43 {
		t.Fatal("subject-bound issuance requires the original real password session")
	}
	owner, err := features.OAuthDeviceSubjectBoundSessions()
	if err != nil {
		t.Fatal("selected subject-bound device companion unavailable", err)
	}
	issued, err := owner.Authorize(ctx, device.DeviceRequest{
		ClientID: referenceDeviceClient, Resource: "https://resource.example",
		Scopes: []string{"identity:read"}, Network: "127.0.0.1",
	}, auth.NewBearerCredential(cookies[0].Value))
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original password session did not issue a committed pending device request")
	}
	var state string
	var detailsWire []byte
	var grants, consents int
	if err := pool.Raw().QueryRow(ctx, `SELECT state,details,(SELECT count(*) FROM oauth_store.grants),(SELECT count(*) FROM oauth_store.consents) FROM oauth_store.devices WHERE device_id=$1`, string(issued.Completion.CommandID)).Scan(&state, &detailsWire, &grants, &consents); err != nil {
		t.Fatal("read exact committed native device record", err)
	}
	details, subject, err := oauthpg.DecodeDeviceIssuanceDetails(detailsWire)
	clear(detailsWire)
	if err != nil || subject == nil || subject.User != user || len(subject.Source) == 0 {
		t.Fatal("device issuance did not persist the original subject and session provenance")
	}
	if details.Grant != nil || state != "pending" || grants != 0 || consents != 0 {
		t.Fatal("subject-bound issuance approved or created consent before explicit confirmation")
	}
	deviceCode, err := issued.DeviceCode.Reveal()
	if err != nil {
		t.Fatal("committed subject-bound device custody unavailable")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(deviceCode)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != deviceCode || len(issued.UserCode) != 9 || issued.UserCode[4] != '-' {
		t.Fatal("subject-bound issuance lost native canonical code custody")
	}
	if issued.VerificationURI != origin+"/v1/oauth-server/device-inspect" || issued.VerificationURIComplete != origin+"/v1/oauth-server/device-inspect?"+(url.Values{"user_code": {issued.UserCode}}).Encode() || issued.Interval != 5*time.Second || !issued.ExpiresAt.After(time.Now()) {
		t.Fatal("subject-bound issuance changed selected URI, expiry or polling policy")
	}
	call := func(method, path, contentType, body string, human bool, status int) map[string]json.RawMessage {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal("construct subject-bound device HTTPS request")
		}
		if contentType != "" {
			request.Header.Set("Content-Type", contentType)
		}
		if human {
			for _, cookie := range cookies {
				request.AddCookie(cookie)
			}
			if method == http.MethodPost {
				request.Header.Set("Origin", origin)
				request.Header.Set("X-CSRF-Token", csrf)
			}
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("actual subject-bound device HTTPS request failed")
		}
		defer response.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if err != nil || len(wire) > 16384 || response.StatusCode != status {
			t.Fatal("subject-bound device HTTPS status or bounded body", method, strings.Split(path, "?")[0], response.StatusCode, "expected", status)
		}
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
			t.Fatal("subject-bound device operation changed browser custody or cache policy")
		}
		var result map[string]json.RawMessage
		if json.Unmarshal(wire, &result) != nil {
			t.Fatal("invalid subject-bound device HTTPS JSON")
		}
		if status != http.StatusOK && (len(result) != 1 || result["error"] == nil) {
			t.Fatal("subject-bound device denial disclosed private state")
		}
		return result
	}
	text := func(result map[string]json.RawMessage, field string) string {
		t.Helper()
		var value string
		if json.Unmarshal(result[field], &value) != nil || value == "" {
			t.Fatal("subject-bound device response missing text field", field)
		}
		return value
	}
	waitForPoll := func() {
		t.Helper()
		timer := time.NewTimer(issued.Interval)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			t.Fatal("subject-bound device journey expired before its poll interval")
		case <-timer.C:
		}
	}
	form := url.Values{"client_id": {referenceDeviceClient}, "grant_type": {device.GrantType}, "device_code": {deviceCode}}
	waitForPoll()
	pending := call(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", form.Encode(), false, http.StatusBadRequest)
	if text(pending, "error") != "authorization_pending" {
		t.Fatal("binding the original password session silently approved the device")
	}
	inspectPath := "/v1/oauth-server/device-inspect?" + (url.Values{"user_code": {strings.ToLower(issued.UserCode)}}).Encode()
	prompt := call(http.MethodGet, inspectPath, "", "", true, http.StatusOK)
	var scopes, resources []string
	var expires time.Time
	if len(prompt) != 5 || text(prompt, "canonical_user_code") != issued.UserCode || text(prompt, "client_display_name") != referenceDeviceClient {
		t.Fatal("same-human inspection lost the canonical code or client display")
	}
	if json.Unmarshal(prompt["scopes"], &scopes) != nil || !slices.Equal(scopes, []string{"identity:read"}) || json.Unmarshal(prompt["resources"], &resources) != nil || !slices.Equal(resources, []string{"https://resource.example"}) {
		t.Fatal("same-human inspection changed the pending scopes or resource")
	}
	if json.Unmarshal(prompt["expires_at"], &expires) != nil || !expires.Equal(issued.ExpiresAt) {
		t.Fatal("same-human inspection changed the pending expiry")
	}
	approval, err := json.Marshal(map[string]string{"user_code": issued.UserCode, "confirmed_user_code": text(prompt, "canonical_user_code")})
	if err != nil {
		t.Fatal("construct explicit subject-bound device approval")
	}
	approved := call(http.MethodPost, "/v1/oauth-server/device-approve", "application/json", string(approval), true, http.StatusOK)
	if len(approved) != 2 || text(approved, "state") != "approved" {
		t.Fatal("same-human explicit comparison and consent did not approve the device")
	}
	var grantSubject string
	if err := pool.Raw().QueryRow(ctx, `SELECT user_id FROM oauth_store.grants WHERE grant_id=$1`, string(issued.Completion.CommandID)).Scan(&grantSubject); err != nil || grantSubject != string(user) {
		t.Fatal("explicit approval did not retain the original issuance subject", err)
	}
	waitForPoll()
	tokens := call(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", form.Encode(), false, http.StatusOK)
	var lifetime int
	if len(tokens) != 5 || text(tokens, "token_type") != "Bearer" || text(tokens, "scope") != "identity:read" || json.Unmarshal(tokens["expires_in"], &lifetime) != nil || lifetime < 1 || lifetime > 60 {
		t.Fatal("explicitly approved subject-bound device did not issue bounded native tokens")
	}
	accessToken, refreshToken := text(tokens, "access_token"), text(tokens, "refresh_token")
	for _, token := range []string{accessToken, refreshToken} {
		decoded, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != token || token == deviceCode || token == cookies[0].Value || token == csrf {
			t.Fatal("subject-bound device token lost separate canonical custody")
		}
	}
	if accessToken == refreshToken {
		t.Fatal("subject-bound device access and refresh custody were not distinct")
	}
	consumed := call(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", form.Encode(), false, http.StatusBadRequest)
	if text(consumed, "error") != "access_denied" {
		t.Fatal("consumed subject-bound device authorized a second token exchange")
	}
}
