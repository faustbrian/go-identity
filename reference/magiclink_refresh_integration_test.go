//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferenceServerHTTPMagicLinkSessionRefresh(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, magicLinkSessionRefresh: true}, false, true)
}

func TestReferenceServerHTTPMagicLinkPersistentSessionRefresh(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, magicLinkSessionRefresh: true, magicLinkPersistentSession: true}, false, true)
}

func proveReferenceMagicLinkSessionRefresh(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, originalCookies []*http.Cookie, originalCSRF, sessionID string, rememberChoice session.RememberChoice) {
	t.Helper()
	owner, err := features.Sessions()
	if err != nil || len(originalCookies) != 1 || originalCSRF == "" {
		t.Fatal("genuine magic-link signin did not deliver original session and synchronizer custody")
	}
	sessionAttributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	csrfAttributes, err := c.HTTPSession.Refresh.CSRFCookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	native := func(cookies []*http.Cookie) session.Session {
		t.Helper()
		var token session.Token
		for _, cookie := range cookies {
			if cookie.Name != sessionAttributes.Name {
				continue
			}
			token, err = session.ParseToken(cookie.Value)
			if err != nil {
				t.Fatal("invalid magic-link session cookie")
			}
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("magic-link cookie lacks native credential custody")
		}
		current, err := owner.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil || !current.Authenticated {
			t.Fatal("magic-link cookie does not authenticate with its native owner")
		}
		return current.Session
	}
	invoke := func(method, path, selectedOrigin, csrf string, cookies []*http.Cookie, body []byte) (*http.Response, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if selectedOrigin != "" {
			request.Header.Set("Origin", selectedOrigin)
		}
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("magic-link session HTTPS request failed", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("magic-link session response cleanup, bound or cache protection failed")
		}
		for _, cookie := range append(append([]*http.Cookie{}, cookies...), response.Cookies()...) {
			if cookie.Value != "" && bytes.Contains(payload, []byte(cookie.Value)) {
				t.Fatal("magic-link session response exposed cookie custody in JSON")
			}
		}
		if csrf != "" && bytes.Contains(payload, []byte(csrf)) {
			t.Fatal("magic-link session response exposed synchronizer custody in JSON")
		}
		return response, payload
	}
	read := func(cookies []*http.Cookie) (sessionhttp.GetResponse, uint64) {
		t.Helper()
		response, payload := invoke(http.MethodGet, "/v1/session/get", "", "", cookies, nil)
		var current sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &current) != nil || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("ordinary magic-link session read failed or delivered custody", response.StatusCode)
		}
		if !current.Authenticated {
			if current.Session != nil || current.Principal != nil || response.Header.Get("X-Session-Version") != "" {
				t.Fatal("denied magic-link cookie disclosed authenticated metadata")
			}
			return current, 0
		}
		version, err := strconv.ParseUint(response.Header.Get("X-Session-Version"), 10, 64)
		if err != nil || version == 0 || response.Header.Get("X-Session-Version") != strconv.FormatUint(version, 10) || current.Session == nil || current.Principal == nil {
			t.Fatal("authenticated magic-link session read lacks current version and principal")
		}
		return current, version
	}
	refresh := func(cookies []*http.Cookie, csrf, selectedOrigin string, version uint64) (*http.Response, sessionhttp.RefreshResponse) {
		t.Helper()
		body, err := json.Marshal(map[string]uint64{"expectedVersion": version})
		if err != nil {
			t.Fatal(err)
		}
		response, payload := invoke(http.MethodPost, "/v1/session/refresh", selectedOrigin, csrf, cookies, body)
		var result sessionhttp.RefreshResponse
		if json.Unmarshal(payload, &result) != nil {
			t.Fatal("magic-link refresh did not return its safe JSON result")
		}
		return response, result
	}
	assertNoDelivery := func(response *http.Response, result sessionhttp.RefreshResponse) {
		t.Helper()
		if result.CommitOutcome != "none" || result.Version != 0 || result.CommandID != "" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("denied magic-link refresh delivered credentials or a committed successor")
		}
	}

	initial, version := read(originalCookies)
	originalRecord := native(originalCookies)
	original, err := originalRecord.Bindings()
	originalMagic, magicErr := originalRecord.MagicLinkAuthentication().Bindings()
	if err != nil || magicErr != nil || !initial.Authenticated || initial.Session.ID != sessionID || version != original.Version || initial.NeedsRefresh || initial.RefreshEligibleAt == nil || original.Authentication.Kind != session.AuthenticationMagicLink {
		t.Fatal("original verified-email magic-link session lost its refresh policy or provenance")
	}
	expectedRemember, err := session.ResolveRememberPolicy(rememberChoice, c.HTTPPreAuth.Lifetime)
	if err != nil || original.Remember != expectedRemember || !initial.Session.AbsoluteExpiresAt.Equal(original.IssuedAt.Add(expectedRemember.AbsoluteTTL())) {
		t.Fatal("magic-link issuance changed the original preauth remember policy or absolute cap")
	}
	assertPersistence := func(cookie *http.Cookie) {
		t.Helper()
		if rememberChoice == session.BrowserSession {
			if cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
				t.Fatal("browser magic-link cookie gained persistence")
			}
			return
		}
		if cookie.MaxAge <= 0 || cookie.MaxAge > int(expectedRemember.AbsoluteTTL()/time.Second) || cookie.Expires.IsZero() || !cookie.Expires.After(time.Now()) || cookie.Expires.After(initial.Session.AbsoluteExpiresAt) || initial.Session.AbsoluteExpiresAt.Sub(cookie.Expires) >= 2*time.Second {
			t.Fatal("persistent magic-link cookie lost persistence or exceeded the original absolute cap")
		}
	}
	assertPersistence(originalCookies[0])
	response, denied := refresh(originalCookies, originalCSRF, origin, version)
	if response.StatusCode != http.StatusConflict || denied.Error != "refresh_deferred" {
		t.Fatal("correctly bound early magic-link refresh was not deferred", response.StatusCode, denied.Error)
	}
	assertNoDelivery(response, denied)
	if !reflect.DeepEqual(native(originalCookies), originalRecord) {
		t.Fatal("deferred magic-link refresh changed original native authority")
	}
	response, denied = refresh(nil, originalCSRF, origin, version)
	if response.StatusCode != http.StatusUnauthorized || denied.Error != "unauthenticated" {
		t.Fatal("magic-link synchronizer acquired a credential fallback", response.StatusCode, denied.Error)
	}
	assertNoDelivery(response, denied)
	foreignBody, err := json.Marshal(map[string]uint64{"expectedVersion": version})
	if err != nil {
		t.Fatal(err)
	}
	foreign, _ := invoke(http.MethodPost, "/v1/session/refresh", "https://foreign.example", originalCSRF, originalCookies, foreignBody)
	if foreign.StatusCode != http.StatusForbidden || foreign.Header.Get("Access-Control-Allow-Origin") != "" || len(foreign.Header.Values("Set-Cookie")) != 0 || foreign.Header.Get("X-CSRF-Token") != "" || !reflect.DeepEqual(native(originalCookies), originalRecord) {
		t.Fatal("foreign origin changed magic-link authority or received browser custody", foreign.StatusCode)
	}

	// session.ResolveRememberPolicy requires a one-minute refresh floor. Wait
	// for that original native deadline instead of changing clocks or records.
	timer := time.NewTimer(time.Until(*initial.RefreshEligibleAt) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("genuine magic-link refresh eligibility exceeded the journey budget")
	}
	eligible, currentVersion := read(originalCookies)
	if !eligible.Authenticated || !eligible.NeedsRefresh || currentVersion != version || !reflect.DeepEqual(native(originalCookies), originalRecord) {
		t.Fatal("ordinary reads changed magic-link authority or failed to expose native eligibility")
	}
	refreshStarted := time.Now()
	response, result := refresh(originalCookies, originalCSRF, origin, version)
	if response.StatusCode != http.StatusOK || result.Error != "" || result.CommitOutcome != "committed" || result.CommandID == "" || result.Version != version+1 || len(response.Cookies()) != 2 {
		t.Fatal("eligible magic-link refresh did not commit one successor and two cookies", response.StatusCode, result.Error, result.CommitOutcome)
	}
	var nextCookie, nextCSRF *http.Cookie
	for _, cookie := range response.Cookies() {
		var expected http.Cookie
		switch cookie.Name {
		case sessionAttributes.Name:
			nextCookie, expected = cookie, sessionAttributes
		case csrfAttributes.Name:
			nextCSRF, expected = cookie, csrfAttributes
		default:
			t.Fatal("magic-link refresh delivered an unrelated cookie")
		}
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.Partitioned || cookie.SameSite != expected.SameSite || cookie.HttpOnly != expected.HttpOnly {
			t.Fatal("magic-link refresh weakened cookie scope")
		}
		assertPersistence(cookie)
		if rememberChoice == session.PersistentSession {
			remainingSeconds := int(initial.Session.AbsoluteExpiresAt.Sub(refreshStarted) / time.Second)
			if cookie.MaxAge >= originalCookies[0].MaxAge || cookie.MaxAge > remainingSeconds {
				t.Fatal("persistent magic-link refresh renewed the original cookie lifetime")
			}
		}
	}
	if nextCookie == nil || nextCSRF == nil || nextCookie.Value == originalCookies[0].Value || nextCSRF.Value == originalCSRF {
		t.Fatal("magic-link refresh did not rotate distinct session and readable synchronizer custody")
	}
	if _, err := session.ParseToken(nextCookie.Value); err != nil {
		t.Fatal("replacement magic-link session cookie is malformed")
	}
	nextProof, err := session.ParseCSRFToken(nextCSRF.Value)
	if err != nil {
		t.Fatal("replacement magic-link synchronizer cookie is malformed")
	}
	replacements := response.Cookies()
	if retired, _ := read(originalCookies); retired.Authenticated {
		t.Fatal("original magic-link cookie still authenticated after refresh")
	}
	nextRead, nextVersion := read(replacements)
	if !nextRead.Authenticated || nextVersion != result.Version || nextRead.Session.ID != sessionID || !reflect.DeepEqual(nextRead.Principal, initial.Principal) || !nextRead.Session.AbsoluteExpiresAt.Equal(initial.Session.AbsoluteExpiresAt) || !nextRead.Session.IssuedAt.Equal(initial.Session.IssuedAt) {
		t.Fatal("magic-link successor changed subject, issuance or absolute expiry")
	}
	nextRecord := native(replacements)
	next, err := nextRecord.Bindings()
	nextMagic, nextMagicErr := nextRecord.MagicLinkAuthentication().Bindings()
	beforeAuthority, beforeErr := original.Authority.Bindings()
	afterAuthority, afterErr := next.Authority.Bindings()
	beforeAuthority.Session.Version = next.Version
	if err != nil || nextMagicErr != nil || beforeErr != nil || afterErr != nil || !reflect.DeepEqual(beforeAuthority, afterAuthority) || originalMagic != nextMagic || next.Authentication != original.Authentication || next.Remember != original.Remember || next.FamilyID != original.FamilyID || next.FamilyVersion != original.FamilyVersion || !next.LastActivityAt.After(original.LastActivityAt) {
		t.Fatal("magic-link refresh changed original authentication, remember choice or non-session authority")
	}
	if err := nextRecord.CSRFState().Check(session.CSRFBinding{TenantID: next.TenantID, SessionID: next.SessionID, SessionVersion: next.Version}, nextProof, c.HTTPSession.Refresh.CSRFKey); err != nil {
		t.Fatal("replacement synchronizer does not match the native successor version")
	}
	response, denied = refresh(originalCookies, originalCSRF, origin, version)
	if response.StatusCode != http.StatusUnauthorized || denied.Error != "unauthenticated" {
		t.Fatal("repeated original magic-link refresh redelivered a successor", response.StatusCode, denied.Error)
	}
	assertNoDelivery(response, denied)
	response, denied = refresh(replacements, originalCSRF, origin, result.Version)
	if response.StatusCode != http.StatusForbidden || denied.Error != "origin_or_csrf_denied" {
		t.Fatal("original synchronizer retained authority over the magic-link successor", response.StatusCode, denied.Error)
	}
	assertNoDelivery(response, denied)
	response, denied = refresh(replacements, nextCSRF.Value, origin, version)
	if response.StatusCode != http.StatusConflict || denied.Error != "stale_version" {
		t.Fatal("replacement synchronizer did not require the current magic-link version", response.StatusCode, denied.Error)
	}
	assertNoDelivery(response, denied)
	if !reflect.DeepEqual(native(replacements), nextRecord) {
		t.Fatal("rejected refresh repeated or changed the committed magic-link successor")
	}
	response, payload := invoke(http.MethodPost, "/v1/session/signout", origin, nextCSRF.Value, replacements, []byte("{}"))
	var signedOut sessionhttp.SignOutResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &signedOut) != nil || !signedOut.SignedOut || signedOut.CommitOutcome != "committed" {
		t.Fatal("replacement magic-link synchronizer could not sign out its committed session", response.StatusCode)
	}
	cleared := make(map[string]bool, 2)
	for _, cookie := range response.Cookies() {
		if cookie.Value != "" || cookie.MaxAge >= 0 || !cookie.Secure || cookie.Path != "/" || cookie.Domain != "" || cleared[cookie.Name] {
			t.Fatal("magic-link signout did not clear the exact host cookie scopes")
		}
		cleared[cookie.Name] = true
	}
	if len(cleared) != 2 || !cleared[sessionAttributes.Name] || !cleared[csrfAttributes.Name] {
		t.Fatal("magic-link signout retained a refresh cookie")
	}
	if signedOut, _ := read(replacements); signedOut.Authenticated {
		t.Fatal("signed-out magic-link successor still authenticated")
	}
}
