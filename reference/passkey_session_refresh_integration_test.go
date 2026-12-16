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
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	passkeypg "github.com/faustbrian/go-passkey/postgres"
)

func TestReferencePostgresPasskeySessionRefreshHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, passkey: true, passkeyKeyed: true,
		passkeySessionHTTP: true, passkeyHTTP: true, passkeySessionRefresh: true,
	}, true)
}

func TestReferencePostgresPasskeyPersistentSessionRefreshHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, passkey: true, passkeyKeyed: true,
		passkeySessionHTTP: true, passkeyHTTP: true, passkeySessionRefresh: true,
		passkeySessionRefreshPersistent: true,
	}, true)
}

// The committed passkey HTTPS journey supplies genuine registration, assertion,
// signin and original browser custody. This continuation owns refresh/read/logout
// assertions only; it neither recreates that graph nor manufactures a source.
func proveReferencePasskeySessionRefresh(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, user identity.UserID, originalCookies []*http.Cookie, originalCSRF string, persistent bool) {
	t.Helper()
	if !c.HTTPPasskeySessionRefresh || c.Session == nil || !c.Session.Passkey || c.Passkey == nil || c.HTTPPreAuth == nil || c.HTTPSession == nil || c.HTTPSession.Refresh == nil || c.HTTPMagicLinkSessionRefresh || c.HTTPEmailOTPSessionRefresh || len(originalCookies) != 1 || originalCSRF == "" {
		t.Fatal("passkey refresh requires its explicit owner and genuine browser custody, not another method's refresh selection")
	}
	owner, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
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
			if cookie.Name == sessionAttributes.Name {
				token, err = session.ParseToken(cookie.Value)
				if err != nil {
					t.Fatal("malformed passkey session cookie")
				}
			}
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		accepted, err := owner.Get(ctx, session.GetRequest{TenantID: c.Passkey.Protocol.TenantID, Credential: credential})
		if err != nil || !accepted.Authenticated {
			t.Fatal("genuine passkey cookie did not authenticate with the composed native owner", err)
		}
		return accepted.Session
	}
	invoke := func(method, path, selectedOrigin, csrf string, cookies []*http.Cookie, body []byte) (*http.Response, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = strings.TrimPrefix(origin, "https://")
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		if selectedOrigin != "" {
			r.Header.Set("Origin", selectedOrigin)
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("passkey session HTTPS request failed", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("passkey session response cleanup, bound or cache policy failed")
		}
		for _, cookie := range append(append([]*http.Cookie{}, cookies...), response.Cookies()...) {
			if cookie.Value != "" && bytes.Contains(payload, []byte(cookie.Value)) {
				t.Fatal("session JSON exposed browser credential custody")
			}
		}
		if csrf != "" && bytes.Contains(payload, []byte(csrf)) {
			t.Fatal("session JSON exposed synchronizer custody")
		}
		return response, payload
	}
	read := func(cookies []*http.Cookie) (sessionhttp.GetResponse, uint64) {
		t.Helper()
		response, payload := invoke(http.MethodGet, "/v1/session/get", "", "", cookies, nil)
		var current sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &current) != nil || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("ordinary passkey session read failed or delivered credentials", response.StatusCode)
		}
		if !current.Authenticated {
			if current.Principal != nil || current.Session != nil || response.Header.Get("X-Session-Version") != "" {
				t.Fatal("denied passkey cookie disclosed authenticated metadata")
			}
			return current, 0
		}
		version, err := strconv.ParseUint(response.Header.Get("X-Session-Version"), 10, 64)
		if err != nil || version == 0 || response.Header.Get("X-Session-Version") != strconv.FormatUint(version, 10) || current.Principal == nil || current.Session == nil {
			t.Fatal("authenticated passkey read lacks the exact native version")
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
			t.Fatal("passkey refresh did not return its safe JSON outcome")
		}
		return response, result
	}
	assertNoDelivery := func(response *http.Response, result sessionhttp.RefreshResponse) {
		t.Helper()
		if result.CommitOutcome != "none" || result.Version != 0 || result.CommandID != "" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("denied passkey refresh delivered a credential or committed successor")
		}
	}
	initial, version := read(originalCookies)
	beforeRecord := native(originalCookies)
	before, err := beforeRecord.Bindings()
	beforeAuthority, authorityErr := before.Authority.Bindings()
	expectedRP, rpErr := passkeypg.PasskeyAuthorityKey(c.Passkey.RPNamespace, before.TenantID, before.UserID)
	_, continued := beforeRecord.CredentialContinuation()
	if err != nil || authorityErr != nil || rpErr != nil {
		t.Fatal("genuine passkey source or RP authority is incomplete", err, authorityErr, rpErr)
	}
	if !initial.Authenticated || initial.NeedsRefresh || initial.RefreshEligibleAt == nil || initial.Session.ID != before.SessionID || initial.Principal.UserID != user || before.UserID != user || version != before.Version {
		t.Fatal("original HTTPS browser did not retain the exact identified native session")
	}
	if before.Authentication.Kind != session.AuthenticationVerified || before.Authentication.Proof.Method != "passkey" || before.Authentication.Proof.Assurance != auth.AssurancePhishingResistant || before.Authentication.Proof.Purpose != "session-issue" {
		t.Fatal("genuine passkey signin did not retain its original UV authentication")
	}
	if beforeRecord.MFAAuthentication() != (session.MFAAuthentication{}) || continued || beforeAuthority.Organization.Present || !beforeAuthority.Passkey.Present || !beforeAuthority.Factor.Present || beforeAuthority.Passkey.Binding.ScopeKey != expectedRP {
		t.Fatal("passkey refresh borrowed another RP, method, factor, continuation or organization")
	}
	choice := session.BrowserSession
	if persistent {
		choice = session.PersistentSession
	}
	expectedRemember, err := session.ResolveRememberPolicy(choice, c.HTTPPreAuth.Lifetime)
	if err != nil || before.Remember != expectedRemember || !initial.Session.AbsoluteExpiresAt.Equal(before.IssuedAt.Add(expectedRemember.AbsoluteTTL())) {
		t.Fatal("passkey signin changed its original preauth remember policy or absolute cap")
	}
	remember, err := before.Remember.Bindings()
	if err != nil || remember.RefreshAfter < time.Minute || !initial.RefreshEligibleAt.Equal(before.LastActivityAt.Add(remember.RefreshAfter)) {
		t.Fatal("passkey refresh changed its original native eligibility", err)
	}
	assertPersistence := func(cookie *http.Cookie) {
		t.Helper()
		if !persistent {
			if cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
				t.Fatal("browser passkey cookie gained persistence")
			}
			return
		}
		if cookie.MaxAge <= 0 || cookie.MaxAge > int(expectedRemember.AbsoluteTTL()/time.Second) || cookie.Expires.IsZero() || !cookie.Expires.After(time.Now()) || cookie.Expires.After(initial.Session.AbsoluteExpiresAt) || initial.Session.AbsoluteExpiresAt.Sub(cookie.Expires) >= 2*time.Second {
			t.Fatal("remembered passkey cookie lost persistence or extended its original absolute cap")
		}
	}
	assertPersistence(originalCookies[0])
	response, denied := refresh(originalCookies, originalCSRF, origin, version)
	if response.StatusCode != http.StatusConflict || denied.Error != "refresh_deferred" {
		t.Fatal("correctly bound early passkey refresh was not deferred", response.StatusCode, denied.Error)
	}
	assertNoDelivery(response, denied)
	for _, missingSession := range [][]*http.Cookie{nil, {{Name: "__Host-identity_flow", Value: originalCookies[0].Value}}} {
		response, denied = refresh(missingSession, originalCSRF, origin, version)
		if response.StatusCode != http.StatusUnauthorized || denied.Error != "unauthenticated" {
			t.Fatal("passkey refresh borrowed synchronizer or pre-auth cookie authority", response.StatusCode, denied.Error)
		}
		assertNoDelivery(response, denied)
	}
	foreignBody, err := json.Marshal(map[string]uint64{"expectedVersion": version})
	if err != nil {
		t.Fatal(err)
	}
	response, _ = invoke(http.MethodPost, "/v1/session/refresh", "https://foreign.example", originalCSRF, originalCookies, foreignBody)
	if response.StatusCode != http.StatusForbidden || response.Header.Get("Access-Control-Allow-Origin") != "" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("foreign origin reached passkey mutation authority", response.StatusCode)
	}
	if !reflect.DeepEqual(native(originalCookies), beforeRecord) {
		t.Fatal("denied or deferred refresh changed the genuine passkey source")
	}
	// Wait for the original recorded one-minute floor; neither clocks, policies,
	// authentication evidence nor stored activity is rewritten by this journey.
	timer := time.NewTimer(time.Until(*initial.RefreshEligibleAt) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("actual passkey refresh eligibility exceeded the journey budget")
	}
	eligible, currentVersion := read(originalCookies)
	if !eligible.Authenticated || !eligible.NeedsRefresh || currentVersion != version || !reflect.DeepEqual(native(originalCookies), beforeRecord) {
		t.Fatal("ordinary reads changed passkey authority or failed to expose native refresh eligibility")
	}
	response, result := refresh(originalCookies, originalCSRF, origin, version)
	if response.StatusCode != http.StatusOK || result.Error != "" || result.CommitOutcome != "committed" || result.CommandID == "" || result.Version != version+1 || len(response.Cookies()) != 2 {
		t.Fatal("eligible HTTPS passkey refresh did not commit exactly one successor", response.StatusCode, result.Error, result.CommitOutcome)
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
			t.Fatal("passkey refresh delivered an unrelated cookie")
		}
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.Partitioned || cookie.HttpOnly != expected.HttpOnly || cookie.SameSite != expected.SameSite {
			t.Fatal("passkey refresh weakened the exact browser cookie policy")
		}
		assertPersistence(cookie)
		if persistent && cookie.MaxAge >= originalCookies[0].MaxAge {
			t.Fatal("remembered passkey refresh renewed rather than decreased remaining cookie lifetime")
		}
	}
	if nextCookie == nil || nextCSRF == nil || nextCookie.Value == originalCookies[0].Value || nextCSRF.Value == originalCSRF {
		t.Fatal("passkey refresh did not replace both original browser credentials")
	}
	nextProof, err := session.ParseCSRFToken(nextCSRF.Value)
	if err != nil {
		t.Fatal(err)
	}
	replacements := response.Cookies()
	if retired, _ := read(originalCookies); retired.Authenticated {
		t.Fatal("original passkey cookie authenticated after its atomic retirement")
	}
	nextRead, nextVersion := read(replacements)
	if !nextRead.Authenticated || nextVersion != result.Version || nextRead.Session.ID != before.SessionID || !reflect.DeepEqual(nextRead.Principal, initial.Principal) || !nextRead.Session.IssuedAt.Equal(initial.Session.IssuedAt) || !nextRead.Session.AbsoluteExpiresAt.Equal(initial.Session.AbsoluteExpiresAt) {
		t.Fatal("passkey successor changed its original owner, issuance or absolute lifetime")
	}
	afterRecord := native(replacements)
	after, err := afterRecord.Bindings()
	afterAuthority, afterErr := after.Authority.Bindings()
	expectedAuthority := beforeAuthority
	expectedAuthority.Session.Version = after.Version
	if err != nil || afterErr != nil || afterAuthority != expectedAuthority || after.Authentication != before.Authentication || after.Remember != before.Remember || after.FamilyID != before.FamilyID || after.FamilyVersion != before.FamilyVersion || !after.LastActivityAt.After(before.LastActivityAt) {
		t.Fatal("HTTPS refresh replaced original UV/proof/RP/factor evidence or the selected lifetime")
	}
	if err := afterRecord.CSRFState().Check(session.CSRFBinding{TenantID: after.TenantID, SessionID: after.SessionID, SessionVersion: after.Version}, nextProof, c.HTTPSession.Refresh.CSRFKey); err != nil {
		t.Fatal("replacement browser synchronizer does not bind the exact native successor", err)
	}
	response, denied = refresh(originalCookies, originalCSRF, origin, version)
	if response.StatusCode != http.StatusUnauthorized || denied.Error != "unauthenticated" {
		t.Fatal("replayed original HTTPS refresh delivered another successor", response.StatusCode, denied.Error)
	}
	assertNoDelivery(response, denied)
	response, denied = refresh(replacements, originalCSRF, origin, result.Version)
	if response.StatusCode != http.StatusForbidden || denied.Error != "origin_or_csrf_denied" {
		t.Fatal("original synchronizer retained authority over the passkey successor", response.StatusCode, denied.Error)
	}
	assertNoDelivery(response, denied)
	response, denied = refresh(replacements, nextCSRF.Value, origin, version)
	if response.StatusCode != http.StatusConflict || denied.Error != "stale_version" {
		t.Fatal("passkey successor accepted a replayed prior version", response.StatusCode, denied.Error)
	}
	assertNoDelivery(response, denied)
	if !reflect.DeepEqual(native(replacements), afterRecord) {
		t.Fatal("rejected HTTPS replays changed the exact committed passkey successor")
	}
	response, payload := invoke(http.MethodPost, "/v1/session/signout", origin, nextCSRF.Value, replacements, []byte("{}"))
	var signedOut sessionhttp.SignOutResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &signedOut) != nil || !signedOut.SignedOut || signedOut.CommitOutcome != "committed" {
		t.Fatal("rotated passkey browser could not sign out its native successor", response.StatusCode)
	}
	cleared := make(map[string]bool, 2)
	for _, cookie := range response.Cookies() {
		if cookie.Value != "" || cookie.MaxAge >= 0 || !cookie.Secure || cookie.Path != "/" || cookie.Domain != "" || cleared[cookie.Name] {
			t.Fatal("passkey signout did not clear the exact rotated host-cookie scopes")
		}
		cleared[cookie.Name] = true
	}
	if len(cleared) != 2 || !cleared[sessionAttributes.Name] || !cleared[csrfAttributes.Name] {
		t.Fatal("passkey signout retained a refresh cookie")
	}
	if signedOut, _ := read(replacements); signedOut.Authenticated {
		t.Fatal("signed-out passkey successor remained authenticated")
	}
}
