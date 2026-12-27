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

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

func TestReferencePostgresManagedConfidentialOIDCConsentDeleteHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthConfidentialOIDCConsentDelete: true,
	})
}

type referenceConsentDeleteGrant struct {
	ClientID, ClientSecret, AccessToken, RefreshToken string
	ClientVersion                                     uint64
	ValidUntil                                        time.Time
	// IDToken is the grant's signed ID token, kept for RP-logout hints.
	IDToken string
}

func proveReferenceOIDCConsentDelete(t *testing.T, ctx context.Context, client *http.Client, origin string, cookies []*http.Cookie, csrf string, target, sibling referenceConsentDeleteGrant) {
	t.Helper()
	issuer, err := url.Parse(origin)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.Path != "" || issuer.RawQuery != "" || issuer.Fragment != "" {
		t.Fatal("consent withdrawal requires the existing fixed HTTPS issuer")
	}
	if client == nil || csrf == "" || target.ClientID == "" || sibling.ClientID == "" || target.ClientID == sibling.ClientID {
		t.Fatal("consent withdrawal requires two distinct genuine managed approvals and the original synchronizer")
	}
	for _, grant := range []referenceConsentDeleteGrant{target, sibling} {
		if grant.ClientSecret == "" || grant.AccessToken == "" || grant.RefreshToken == "" || !time.Now().Before(grant.ValidUntil) {
			t.Fatal("consent withdrawal requires original unrotated live managed grants")
		}
	}
	var credential *http.Cookie
	for _, cookie := range cookies {
		if cookie == nil || cookie.Name != "__Host-session" {
			continue
		}
		if credential != nil || cookie.Value == "" || !cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" {
			t.Fatal("consent withdrawal requires the original ordinary password-session cookie")
		}
		credential = cookie
	}
	if credential == nil {
		t.Fatal("consent withdrawal lacks the original ordinary password-session cookie")
	}

	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, path, contentType, body string) *http.Request {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(body))
		if err != nil {
			t.Fatal("construct local consent withdrawal HTTPS request")
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		return req
	}
	call := func(req *http.Request, want int) map[string]json.RawMessage {
		t.Helper()
		response, err := browser.Do(req)
		if err != nil {
			t.Fatal("local consent withdrawal HTTPS request failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.TLS == nil || readErr != nil || closeErr != nil || len(wire) > 16384 || response.StatusCode != want {
			t.Fatalf("%s %s: got status %d; want %d with a bounded complete HTTPS response", req.Method, req.URL.Path, response.StatusCode, want)
		}
		if response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Authorization") != "" || response.Header.Get("Location") != "" {
			t.Fatal("consent withdrawal witness lost its private credential-free JSON response")
		}
		for _, secret := range []string{credential.Value, csrf, target.ClientSecret, target.AccessToken, target.RefreshToken, sibling.ClientSecret, sibling.AccessToken, sibling.RefreshToken} {
			if bytes.Contains(wire, []byte(secret)) {
				t.Fatal("consent withdrawal response disclosed retained credential material")
			}
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &fields) != nil || fields == nil {
			t.Fatal("consent withdrawal witness did not return a JSON object")
		}
		return fields
	}
	requireError := func(fields map[string]json.RawMessage, want string) {
		t.Helper()
		var code string
		if len(fields) != 1 || json.Unmarshal(fields["error"], &code) != nil || code != want {
			t.Fatal("consent withdrawal witness returned an unexpected denial projection")
		}
	}
	decodeConsent := func(wire json.RawMessage) referenceOIDCConsentRead {
		t.Helper()
		var fields map[string]json.RawMessage
		var consent referenceOIDCConsentRead
		if json.Unmarshal(wire, &fields) != nil || len(fields) != 5 || json.Unmarshal(wire, &consent) != nil {
			t.Fatal("consent withdrawal changed the closed approval projection")
		}
		for _, name := range []string{"id", "clientID", "scopes", "version", "grantedAt"} {
			if fields[name] == nil || bytes.Equal(bytes.TrimSpace(fields[name]), []byte("null")) {
				t.Fatal("consent withdrawal approval omitted required safe metadata")
			}
		}
		granted, err := time.Parse(time.RFC3339Nano, consent.GrantedAt)
		if consent.ID == "" || consent.ClientID == "" || consent.Version == 0 || !reflect.DeepEqual(consent.Scopes, []string{"openid"}) || err != nil || granted.IsZero() || !strings.HasSuffix(consent.GrantedAt, "Z") {
			t.Fatal("consent withdrawal approval lost its identity, version, openid grant or UTC grant time")
		}
		return consent
	}
	read := func(path string, want int) map[string]json.RawMessage {
		req := request(http.MethodGet, path, "", "")
		req.AddCookie(credential)
		return call(req, want)
	}
	listed := read("/v1/oauth-server/consent-list?limit=64", http.StatusOK)
	var page []json.RawMessage
	if len(listed) != 1 || listed["page"] == nil || bytes.Equal(bytes.TrimSpace(listed["page"]), []byte("null")) || json.Unmarshal(listed["page"], &page) != nil || len(page) != 2 {
		t.Fatal("consent withdrawal requires exactly the two genuine approvals in one limit=64 page")
	}
	approvals := make(map[string]referenceOIDCConsentRead, 2)
	for _, entry := range page {
		approval := decodeConsent(entry)
		if approval.ClientID != target.ClientID && approval.ClientID != sibling.ClientID || approvals[approval.ClientID].ID != "" {
			t.Fatal("consent withdrawal list repeated or substituted a managed approval")
		}
		approvals[approval.ClientID] = approval
	}
	targetApproval, siblingApproval := approvals[target.ClientID], approvals[sibling.ClientID]
	if targetApproval.ID == "" || siblingApproval.ID == "" || targetApproval.ID == siblingApproval.ID {
		t.Fatal("consent withdrawal did not find distinct target and sibling approvals")
	}
	getPath := func(id string) string {
		return "/v1/oauth-server/consent-get?" + url.Values{"consentID": {id}}.Encode()
	}
	requireApproval := func(approval referenceOIDCConsentRead) {
		t.Helper()
		fields := read(getPath(approval.ID), http.StatusOK)
		if len(fields) != 1 || fields["consent"] == nil || !reflect.DeepEqual(decodeConsent(fields["consent"]), approval) {
			t.Fatal("consent withdrawal changed an approval before its authorized removal")
		}
	}
	userInfo := func(grant referenceConsentDeleteGrant, want int) string {
		t.Helper()
		req := request(http.MethodGet, "/oauth2/userinfo", "", "")
		req.Header.Set("Authorization", "Bearer "+grant.AccessToken)
		fields := call(req, want)
		if want != http.StatusOK {
			requireError(fields, "invalid_token")
			return ""
		}
		var subject string
		if len(fields) != 1 || json.Unmarshal(fields["sub"], &subject) != nil || subject == "" || !time.Now().Before(grant.ValidUntil) {
			t.Fatal("consent withdrawal requires a live subject-only bearer UserInfo result")
		}
		return subject
	}
	requireApproval(targetApproval)
	requireApproval(siblingApproval)
	targetSubject := userInfo(target, http.StatusOK)
	siblingSubject := userInfo(sibling, http.StatusOK)
	deleteRequest := func(version uint64, proof string) *http.Request {
		t.Helper()
		body, err := json.Marshal(struct {
			ConsentID string `json:"consentID"`
			Version   uint64 `json:"version"`
		}{targetApproval.ID, version})
		if err != nil {
			t.Fatal("encode original consent withdrawal")
		}
		req := request(http.MethodPost, "/v1/oauth-server/consent-delete", "application/json", string(body))
		req.Header.Set("Origin", origin)
		if proof != "" {
			req.Header.Set("X-CSRF-Token", proof)
		}
		req.AddCookie(credential)
		return req
	}
	staleVersion := targetApproval.Version + 1
	if staleVersion == 0 {
		staleVersion = targetApproval.Version - 1
	}
	for _, denied := range []*http.Request{deleteRequest(targetApproval.Version, ""), deleteRequest(staleVersion, csrf)} {
		requireError(call(denied, http.StatusForbidden), "authorization_denied")
		requireApproval(targetApproval)
		if userInfo(target, http.StatusOK) != targetSubject {
			t.Fatal("denied consent withdrawal changed original bearer authority")
		}
	}
	completion := func(fields map[string]json.RawMessage, replayed bool) identity.CommandID {
		t.Helper()
		var deleted bool
		var commit map[string]json.RawMessage
		if len(fields) != 2 || json.Unmarshal(fields["deleted"], &deleted) != nil || !deleted || json.Unmarshal(fields["completion"], &commit) != nil || len(commit) != 3 {
			t.Fatal("consent withdrawal did not return its closed committed result")
		}
		var outcome, command string
		var replay bool
		if json.Unmarshal(commit["outcome"], &outcome) != nil || outcome != "committed" || json.Unmarshal(commit["commandID"], &command) != nil || json.Unmarshal(commit["replayed"], &replay) != nil || replay != replayed || bytes.Equal(bytes.TrimSpace(commit["replayed"]), []byte("null")) {
			t.Fatal("consent withdrawal lost its committed command or explicit replay observation")
		}
		id, err := identity.ParseCommandID(command)
		if err != nil {
			t.Fatal("consent withdrawal returned a noncanonical command identity")
		}
		return id
	}
	commandID := completion(call(deleteRequest(targetApproval.Version, csrf), http.StatusOK), false)
	if completion(call(deleteRequest(targetApproval.Version, csrf), http.StatusOK), true) != commandID {
		t.Fatal("exact original consent withdrawal retry changed the committed command")
	}
	requireError(read(getPath(targetApproval.ID), http.StatusForbidden), "authorization_denied")
	userInfo(target, http.StatusUnauthorized)
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {target.RefreshToken}}
	req := request(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", refresh.Encode())
	req.SetBasicAuth(target.ClientID, target.ClientSecret)
	requireError(call(req, http.StatusBadRequest), "invalid_grant")
	if !time.Now().Before(target.ValidUntil) {
		t.Fatal("target bearer expired before consent withdrawal denial was established")
	}
	requireApproval(siblingApproval)
	if userInfo(sibling, http.StatusOK) != siblingSubject {
		t.Fatal("target consent withdrawal changed sibling bearer authority")
	}
	fields := read("/v1/session/get", http.StatusOK)
	wire, err := json.Marshal(fields)
	var active sessionhttp.GetResponse
	if err != nil || json.Unmarshal(wire, &active) != nil || !active.Authenticated || active.Principal == nil || active.Session == nil || active.Anonymous != nil {
		t.Fatal("target consent withdrawal revoked the original ordinary password session")
	}
}
