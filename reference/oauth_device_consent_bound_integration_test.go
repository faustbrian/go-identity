//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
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

func TestReferencePostgresOAuthDeviceConsentBoundSessionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthDevice: true, oauthDeviceConsentBound: true,
	})
}

func proveReferenceDeviceConsentBoundSessionHTTPS(t *testing.T, ctx context.Context, features reference.FeatureSet, pool *database.Pool, user identity.UserID, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	if len(cookies) != 1 || cookies[0] == nil || cookies[0].Value == "" || len(csrf) != 43 {
		t.Fatal("consent prebinding requires the original genuine password session")
	}
	owner, err := features.OAuthDeviceConsentBoundSessions()
	if err != nil {
		t.Fatal("selected consent-bound companion unavailable", err)
	}
	request := device.DeviceRequest{ClientID: referenceDeviceClient, Resource: "https://resource.example", Scopes: []string{"identity:read"}, Network: "127.0.0.1"}
	browser := auth.NewBearerCredential(cookies[0].Value)
	if out, err := owner.Authorize(ctx, request, browser); !errors.Is(err, device.ErrAccessDenied) || out.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("missing consent silently selected unbound issuance", err)
	}
	call := func(method, path, contentType, body string, human bool, want int) map[string]json.RawMessage {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if human {
			req.AddCookie(cookies[0])
			if method == http.MethodPost {
				req.Header.Set("Origin", origin)
				req.Header.Set("X-CSRF-Token", csrf)
			}
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal("actual consent-bound device HTTPS request failed")
		}
		defer response.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if err != nil || len(wire) > 16384 || response.StatusCode != want || response.TLS == nil {
			t.Fatal("consent-bound device HTTPS status or bounded body", path, response.StatusCode, "expected", want)
		}
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
			t.Fatal("consent-bound device operation changed browser custody or cache policy")
		}
		var result map[string]json.RawMessage
		if json.Unmarshal(wire, &result) != nil || result == nil || want != http.StatusOK && (len(result) != 1 || result["error"] == nil) {
			t.Fatal("consent-bound device returned an invalid or disclosing response")
		}
		return result
	}
	text := func(result map[string]json.RawMessage, field string) string {
		t.Helper()
		var value string
		if json.Unmarshal(result[field], &value) != nil || value == "" {
			t.Fatal("device response omitted text field", field)
		}
		return value
	}
	approve := func(code string) {
		t.Helper()
		body, err := json.Marshal(map[string]string{"user_code": code, "confirmed_user_code": code})
		if err != nil {
			t.Fatal(err)
		}
		out := call(http.MethodPost, "/v1/oauth-server/device-approve", "application/json", string(body), true, http.StatusOK)
		if text(out, "state") != "approved" {
			t.Fatal("explicit same-subject approval failed")
		}
	}
	initial := call(http.MethodPost, "/oauth2/device_authorization", "application/x-www-form-urlencoded", url.Values{
		"client_id": {referenceDeviceClient}, "scope": {"identity:read"}, "resource": {"https://resource.example"},
	}.Encode(), false, http.StatusOK)
	approve(text(initial, "user_code"))
	issued, err := owner.Authorize(ctx, request, browser)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine existing consent did not issue pending device custody", err)
	}
	var detailsWire []byte
	var state, originalConsent string
	var grants, consents int
	if err := pool.Raw().QueryRow(ctx, `SELECT state,details,(SELECT consent_id FROM oauth_store.consents WHERE tenant_id=$2 AND user_id=$3 AND client_id=$4),(SELECT count(*) FROM oauth_store.grants),(SELECT count(*) FROM oauth_store.consents) FROM oauth_store.devices WHERE device_id=$1`, string(issued.Completion.CommandID), string(otpTenant), string(user), referenceDeviceClient).Scan(&state, &detailsWire, &originalConsent, &grants, &consents); err != nil {
		t.Fatal("read exact original consent-bound device record", err)
	}
	details, subject, err := oauthpg.DecodeDeviceIssuanceDetails(detailsWire)
	clear(detailsWire)
	if err != nil || subject == nil || subject.User != user || subject.Consent == nil || subject.Consent.ID != originalConsent || subject.Consent.Version == 0 || subject.Consent.Generation == 0 || state != "pending" || details.Grant != nil || grants != 1 || consents != 1 {
		t.Fatal("consent prebinding changed original subject/consent or silently created approval", err)
	}
	prompt := call(http.MethodGet, "/v1/oauth-server/device-inspect?"+url.Values{"user_code": {issued.UserCode}}.Encode(), "", "", true, http.StatusOK)
	if text(prompt, "canonical_user_code") != issued.UserCode || text(prompt, "client_display_name") != referenceDeviceClient {
		t.Fatal("consent-bound device inspection changed original display")
	}
	approve(issued.UserCode)
	code, err := issued.DeviceCode.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"client_id": {referenceDeviceClient}, "grant_type": {device.GrantType}, "device_code": {code}}
	timer := time.NewTimer(issued.Interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("consent-bound device journey exceeded its original interval budget")
	case <-timer.C:
	}
	tokens := call(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", form.Encode(), false, http.StatusOK)
	if len(tokens) != 5 || text(tokens, "scope") != "identity:read" || text(tokens, "token_type") != "Bearer" || text(tokens, "access_token") == code || text(tokens, "refresh_token") == code {
		t.Fatal("consent-bound device changed token scope or custody")
	}
	consumed := call(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", form.Encode(), false, http.StatusBadRequest)
	if text(consumed, "error") != "access_denied" {
		t.Fatal("consent-bound device issued a second token result")
	}
	var grantConsent, grantSubject string
	var grantGeneration uint64
	if err := pool.Raw().QueryRow(ctx, `SELECT consent_id,consent_generation,user_id FROM oauth_store.grants WHERE grant_id=$1`, string(issued.Completion.CommandID)).Scan(&grantConsent, &grantGeneration, &grantSubject); err != nil || grantConsent != originalConsent || grantGeneration != subject.Consent.Generation || grantSubject != string(user) {
		t.Fatal("token issuance replaced original consent generation or subject", err)
	}
}
