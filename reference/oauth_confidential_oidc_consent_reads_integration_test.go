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
)

type referenceOIDCConsentRead struct {
	ID        string   `json:"id"`
	ClientID  string   `json:"clientID"`
	Scopes    []string `json:"scopes"`
	Version   uint64   `json:"version"`
	GrantedAt string   `json:"grantedAt"`
}

func TestReferencePostgresManagedConfidentialOIDCConsentReadsHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthConfidentialOIDCConsentReads: true,
	})
}

func proveReferenceOIDCConsentReads(t *testing.T, ctx context.Context, client *http.Client, origin string, cookies []*http.Cookie, clientIDs []string, withdrawReadAuthority func()) {
	t.Helper()
	issuer, err := url.Parse(origin)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.Path != "" || issuer.RawQuery != "" || issuer.Fragment != "" {
		t.Fatal("consent reads require the existing fixed HTTPS issuer")
	}
	if client == nil || len(clientIDs) != 2 || clientIDs[0] == "" || clientIDs[1] == "" || clientIDs[0] == clientIDs[1] {
		t.Fatal("consent reads require two distinct genuinely approved managed clients")
	}
	var credential *http.Cookie
	for _, cookie := range cookies {
		if cookie == nil || cookie.Name != "__Host-session" {
			continue
		}
		if credential != nil || cookie.Value == "" || !cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" {
			t.Fatal("consent reads require the original ordinary password-session cookie")
		}
		credential = cookie
	}
	if credential == nil {
		t.Fatal("consent reads lack the original ordinary password-session cookie")
	}

	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	read := func(path string, cookie *http.Cookie, want int) map[string]json.RawMessage {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
		if err != nil {
			t.Fatal("construct local consent HTTPS read")
		}
		if cookie != nil {
			request.AddCookie(cookie)
		}
		response, err := browser.Do(request)
		if err != nil {
			t.Fatal("local consent HTTPS read failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.StatusCode != want || readErr != nil || closeErr != nil || len(wire) > 16384 {
			t.Fatalf("GET %s: got status %d; want %d with a bounded complete response", request.URL.Path, response.StatusCode, want)
		}
		if response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Authorization") != "" || response.Header.Get("Location") != "" || bytes.Contains(wire, []byte(credential.Value)) {
			t.Fatal("consent read violated no-store credential-free JSON response custody")
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &fields) != nil || fields == nil {
			t.Fatal("consent read did not return a JSON object")
		}
		return fields
	}
	decodeConsent := func(wire json.RawMessage) referenceOIDCConsentRead {
		t.Helper()
		var fields map[string]json.RawMessage
		var consent referenceOIDCConsentRead
		if json.Unmarshal(wire, &fields) != nil || len(fields) != 5 || json.Unmarshal(wire, &consent) != nil {
			t.Fatal("consent entry changed its closed safe projection")
		}
		for _, name := range []string{"id", "clientID", "scopes", "version", "grantedAt"} {
			if fields[name] == nil || bytes.Equal(bytes.TrimSpace(fields[name]), []byte("null")) {
				t.Fatal("consent entry omitted required safe metadata")
			}
		}
		granted, err := time.Parse(time.RFC3339Nano, consent.GrantedAt)
		if consent.ID == "" || consent.ClientID == "" || !reflect.DeepEqual(consent.Scopes, []string{"openid"}) || consent.Version == 0 || err != nil || granted.IsZero() || !strings.HasSuffix(consent.GrantedAt, "Z") {
			t.Fatal("consent entry lost its approval identity, openid grant, positive version or UTC grant time")
		}
		return consent
	}
	listPath := func(cursor string) string {
		query := url.Values{"limit": {"1"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		return "/v1/oauth-server/consent-list?" + query.Encode()
	}
	getPath := func(consentID string) string {
		return "/v1/oauth-server/consent-get?" + url.Values{"consentID": {consentID}}.Encode()
	}

	expected := map[string]bool{clientIDs[0]: true, clientIDs[1]: true}
	seenConsents, seenClients, seenCursors := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var approvals []referenceOIDCConsentRead
	cursor, complete, traversed := "", false, false
	for pageIndex := 0; pageIndex < 3; pageIndex++ {
		fields := read(listPath(cursor), credential, http.StatusOK)
		if len(fields) < 1 || len(fields) > 2 || fields["page"] == nil || bytes.Equal(bytes.TrimSpace(fields["page"]), []byte("null")) {
			t.Fatal("consent list lacks its closed non-null page envelope")
		}
		for name := range fields {
			if name != "page" && name != "nextCursor" {
				t.Fatal("consent list disclosed fields outside its safe envelope")
			}
		}
		var page []json.RawMessage
		if json.Unmarshal(fields["page"], &page) != nil || len(page) > 1 {
			t.Fatal("consent list changed its array shape or exceeded limit=1")
		}
		for _, entry := range page {
			consent := decodeConsent(entry)
			if !expected[consent.ClientID] || seenConsents[consent.ID] || seenClients[consent.ClientID] {
				t.Fatal("consent pagination repeated an approval or returned a different managed client")
			}
			seenConsents[consent.ID], seenClients[consent.ClientID] = true, true
			approvals = append(approvals, consent)
		}
		next := ""
		if raw, present := fields["nextCursor"]; present {
			if json.Unmarshal(raw, &next) != nil || next == "" {
				t.Fatal("consent list returned an empty or non-string pagination cursor")
			}
		}
		if next == "" {
			complete = true
			break
		}
		if len(page) != 1 || seenCursors[next] {
			t.Fatal("consent list did not advance opaque limit=1 pagination")
		}
		seenCursors[next], traversed, cursor = true, true, next
	}
	if !complete || !traversed || len(approvals) != 2 || len(seenClients) != len(expected) {
		t.Fatal("opaque consent pagination did not return exactly both genuine managed-client approvals")
	}
	for _, approval := range approvals {
		fields := read(getPath(approval.ID), credential, http.StatusOK)
		if len(fields) != 1 || fields["consent"] == nil || !reflect.DeepEqual(decodeConsent(fields["consent"]), approval) {
			t.Fatal("consent point read did not exactly match the listed genuine approval")
		}
	}
	requireDenied := func(path string, cookie *http.Cookie) {
		t.Helper()
		fields := read(path, cookie, http.StatusForbidden)
		var code string
		if len(fields) != 1 || json.Unmarshal(fields["error"], &code) != nil || code != "authorization_denied" {
			t.Fatal("unauthorized consent read did not return only the standard authorization denial")
		}
	}
	paths := []string{listPath(""), getPath(approvals[0].ID)}
	for _, path := range paths {
		requireDenied(path, nil)
	}
	withdrawReadAuthority()
	for _, path := range paths {
		requireDenied(path, credential)
	}
}
