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

func TestReferencePostgresManagedConfidentialOIDCConsentUpdateHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthConfidentialOIDCConsentUpdate: true,
	})
}

func proveReferenceOIDCConsentUpdate(t *testing.T, ctx context.Context, client *http.Client, origin string, cookies []*http.Cookie, csrf string, target, sibling referenceConsentDeleteGrant, clientVersion uint64, resource string, approveNarrower func()) {
	t.Helper()
	issuer, err := url.Parse(origin)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.Path != "" || issuer.RawQuery != "" || issuer.Fragment != "" {
		t.Fatal("consent update requires the existing fixed HTTPS issuer")
	}
	if client == nil || csrf == "" || target.ClientID == "" || sibling.ClientID == "" || target.ClientID == sibling.ClientID || clientVersion == 0 || resource == "" || approveNarrower == nil {
		t.Fatal("consent update requires genuine managed approvals, current client policy and the original synchronizer")
	}
	for _, grant := range []referenceConsentDeleteGrant{target, sibling} {
		if grant.ClientSecret == "" || grant.AccessToken == "" || grant.RefreshToken == "" || !time.Now().Before(grant.ValidUntil) {
			t.Fatal("consent update requires original unrotated live managed grants")
		}
	}
	var credential *http.Cookie
	for _, cookie := range cookies {
		if cookie == nil || cookie.Name != "__Host-session" {
			continue
		}
		if credential != nil || cookie.Value == "" || !cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" {
			t.Fatal("consent update requires the original ordinary password-session cookie")
		}
		credential = cookie
	}
	if credential == nil {
		t.Fatal("consent update lacks the original ordinary password-session cookie")
	}

	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, path, contentType, body string) *http.Request {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(body))
		if err != nil {
			t.Fatal("construct local consent update HTTPS request")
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
			t.Fatal("local consent update HTTPS request failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.TLS == nil || readErr != nil || closeErr != nil || len(wire) > 16384 || response.StatusCode != want {
			t.Fatalf("%s %s: got status %d; want %d with a bounded complete HTTPS response", req.Method, req.URL.Path, response.StatusCode, want)
		}
		if response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Authorization") != "" || response.Header.Get("Location") != "" {
			t.Fatal("consent update witness lost its private credential-free JSON response")
		}
		for _, secret := range []string{credential.Value, csrf, target.ClientSecret, target.AccessToken, target.RefreshToken, sibling.ClientSecret, sibling.AccessToken, sibling.RefreshToken} {
			if bytes.Contains(wire, []byte(secret)) {
				t.Fatal("consent update response disclosed retained credential material")
			}
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &fields) != nil || fields == nil {
			t.Fatal("consent update witness did not return a JSON object")
		}
		return fields
	}
	requireError := func(fields map[string]json.RawMessage, want string) {
		t.Helper()
		var code string
		if len(fields) != 1 || json.Unmarshal(fields["error"], &code) != nil || code != want {
			t.Fatal("consent update witness returned an unexpected denial projection")
		}
	}
	decodeConsent := func(wire json.RawMessage) referenceOIDCConsentRead {
		t.Helper()
		var fields map[string]json.RawMessage
		var consent referenceOIDCConsentRead
		if json.Unmarshal(wire, &fields) != nil || len(fields) != 5 || json.Unmarshal(wire, &consent) != nil {
			t.Fatal("consent update changed the closed approval projection")
		}
		for _, name := range []string{"id", "clientID", "scopes", "version", "grantedAt"} {
			if fields[name] == nil || bytes.Equal(bytes.TrimSpace(fields[name]), []byte("null")) {
				t.Fatal("consent update approval omitted required safe metadata")
			}
		}
		granted, err := time.Parse(time.RFC3339Nano, consent.GrantedAt)
		if consent.ID == "" || consent.ClientID == "" || consent.Version == 0 || len(consent.Scopes) == 0 || err != nil || granted.IsZero() || !strings.HasSuffix(consent.GrantedAt, "Z") {
			t.Fatal("consent update approval lost its identity, version, scopes or UTC grant time")
		}
		return consent
	}
	read := func(path string) map[string]json.RawMessage {
		t.Helper()
		req := request(http.MethodGet, path, "", "")
		req.AddCookie(credential)
		return call(req, http.StatusOK)
	}
	listed := read("/v1/oauth-server/consent-list?limit=64")
	var page []json.RawMessage
	if len(listed) != 1 || listed["page"] == nil || bytes.Equal(bytes.TrimSpace(listed["page"]), []byte("null")) || json.Unmarshal(listed["page"], &page) != nil || len(page) != 2 {
		t.Fatal("consent update requires exactly two genuine approvals in one limit=64 page")
	}
	approvals := make(map[string]referenceOIDCConsentRead, 2)
	for _, entry := range page {
		approval := decodeConsent(entry)
		if approval.ClientID != target.ClientID && approval.ClientID != sibling.ClientID || approvals[approval.ClientID].ID != "" || !reflect.DeepEqual(approval.Scopes, []string{"email", "openid"}) {
			t.Fatal("consent update list repeated or substituted a broad managed approval")
		}
		approvals[approval.ClientID] = approval
	}
	targetApproval, siblingApproval := approvals[target.ClientID], approvals[sibling.ClientID]
	if targetApproval.ID == "" || siblingApproval.ID == "" || targetApproval.ID == siblingApproval.ID {
		t.Fatal("consent update did not find distinct target and sibling approvals")
	}
	getApproval := func(id string) referenceOIDCConsentRead {
		t.Helper()
		fields := read("/v1/oauth-server/consent-get?" + url.Values{"consentID": {id}}.Encode())
		if len(fields) != 1 || fields["consent"] == nil {
			t.Fatal("consent update changed the closed point-read envelope")
		}
		return decodeConsent(fields["consent"])
	}
	requireApproval := func(approval referenceOIDCConsentRead) {
		t.Helper()
		if !reflect.DeepEqual(getApproval(approval.ID), approval) {
			t.Fatal("consent update unexpectedly changed an original approval")
		}
	}
	userInfo := func(grant referenceConsentDeleteGrant, want int) string {
		t.Helper()
		req := request(http.MethodGet, "/oauth2/userinfo", "", "")
		req.Header.Set("Authorization", "Bearer "+grant.AccessToken)
		fields := call(req, want)
		if !time.Now().Before(grant.ValidUntil) {
			t.Fatal("original bearer expired before consent update authority was established")
		}
		if want != http.StatusOK {
			requireError(fields, "invalid_token")
			return ""
		}
		var subject, email string
		var verified bool
		if len(fields) != 3 || json.Unmarshal(fields["sub"], &subject) != nil || subject == "" || json.Unmarshal(fields["email"], &email) != nil || email != "registered@example.invalid" || json.Unmarshal(fields["email_verified"], &verified) != nil || !verified {
			t.Fatal("consent update requires the genuine broad email UserInfo result")
		}
		return subject
	}
	readSession := func() sessionhttp.GetResponse {
		t.Helper()
		wire, err := json.Marshal(read("/v1/session/get"))
		var active sessionhttp.GetResponse
		if err != nil || json.Unmarshal(wire, &active) != nil || !active.Authenticated || active.Principal == nil || active.Session == nil || active.Anonymous != nil {
			t.Fatal("consent update lost the original ordinary password session")
		}
		return active
	}
	requireApproval(targetApproval)
	requireApproval(siblingApproval)
	targetSubject := userInfo(target, http.StatusOK)
	siblingSubject := userInfo(sibling, http.StatusOK)
	if targetSubject != siblingSubject {
		t.Fatal("consent update approvals did not belong to the same ordinary session subject")
	}
	originalSession := readSession()
	updateRequest := func(version uint64, key string) *http.Request {
		t.Helper()
		body, err := json.Marshal(struct {
			ConsentID     string   `json:"consentID"`
			Version       uint64   `json:"version"`
			ClientID      string   `json:"clientID"`
			ClientVersion uint64   `json:"clientVersion"`
			Resource      string   `json:"resource"`
			Scopes        []string `json:"scopes"`
		}{targetApproval.ID, version, target.ClientID, clientVersion, resource, []string{"openid"}})
		if err != nil {
			t.Fatal("encode original consent update")
		}
		req := request(http.MethodPost, "/v1/oauth-server/consent-update", "application/json", string(body))
		req.Header.Set("Origin", origin)
		req.Header.Set("X-CSRF-Token", csrf)
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		req.AddCookie(credential)
		return req
	}
	requireError(call(updateRequest(targetApproval.Version, ""), http.StatusBadRequest), "invalid_request")
	requireApproval(targetApproval)
	if userInfo(target, http.StatusOK) != targetSubject {
		t.Fatal("missing-key consent update changed original bearer authority")
	}
	completion := func(fields map[string]json.RawMessage, replayed bool) identity.CommandID {
		t.Helper()
		var updated bool
		var commit map[string]json.RawMessage
		if len(fields) != 2 || json.Unmarshal(fields["updated"], &updated) != nil || !updated || json.Unmarshal(fields["completion"], &commit) != nil || len(commit) != 3 {
			t.Fatal("consent update did not return its closed committed result")
		}
		var outcome, command string
		var replay bool
		if json.Unmarshal(commit["outcome"], &outcome) != nil || outcome != "committed" || json.Unmarshal(commit["commandID"], &command) != nil || json.Unmarshal(commit["replayed"], &replay) != nil || replay != replayed || bytes.Equal(bytes.TrimSpace(commit["replayed"]), []byte("null")) {
			t.Fatal("consent update lost its committed command or explicit replay observation")
		}
		id, err := identity.ParseCommandID(command)
		if err != nil {
			t.Fatal("consent update returned a noncanonical command identity")
		}
		return id
	}
	const key = "reference-original-consent-update"
	commandID := completion(call(updateRequest(targetApproval.Version, key), http.StatusOK), false)
	if completion(call(updateRequest(targetApproval.Version, key), http.StatusOK), true) != commandID {
		t.Fatal("exact original consent update retry changed the committed command")
	}
	changedVersion := targetApproval.Version + 1
	if changedVersion == 0 {
		changedVersion = targetApproval.Version - 1
	}
	requireError(call(updateRequest(changedVersion, key), http.StatusConflict), "conflict")
	current := getApproval(targetApproval.ID)
	if current.ID != targetApproval.ID || current.ClientID != targetApproval.ClientID || current.Version <= targetApproval.Version || !reflect.DeepEqual(current.Scopes, []string{"openid"}) {
		t.Fatal("consent update did not persist narrower scopes with an advancing native version")
	}
	userInfo(target, http.StatusUnauthorized)
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {target.RefreshToken}}
	req := request(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", refresh.Encode())
	req.SetBasicAuth(target.ClientID, target.ClientSecret)
	requireError(call(req, http.StatusBadRequest), "invalid_grant")
	if !time.Now().Before(target.ValidUntil) {
		t.Fatal("target bearer expired before consent update denial was established")
	}
	requireApproval(siblingApproval)
	if userInfo(sibling, http.StatusOK) != siblingSubject {
		t.Fatal("target consent update changed sibling bearer authority")
	}
	active := readSession()
	if !reflect.DeepEqual(active.Principal, originalSession.Principal) || !reflect.DeepEqual(active.Session, originalSession.Session) {
		t.Fatal("target consent update changed the original ordinary password session")
	}
	approveNarrower()
}
