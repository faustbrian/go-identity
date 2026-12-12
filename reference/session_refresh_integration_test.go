//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

type referenceSessionRefreshPolicy struct{ fallback authorization.Service }

func (p referenceSessionRefreshPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if string(r.Tenant) == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser && r.Action == "identity.session.refresh" && r.Resource.Type == "identity.user" && string(r.Resource.ID) == string(r.Subject.ID) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	if p.fallback != nil {
		return p.fallback.Decide(ctx, c)
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

func configureReferenceSessionRefresh(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	csrfCookie, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_refresh_csrf", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTPSession.Refresh = &reference.HTTPSessionRefreshConfiguration{
		LookupKey:  c.PasswordSignin.Native.Issuance.LookupKey,
		CSRFKey:    c.PasswordSignin.Native.CSRFKey,
		CSRFCookie: csrfCookie,
	}
}

func TestReferenceServerNativeSessionRefresh(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionRefresh: true})
}

func proveReferenceSessionRefresh(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, certificate *x509.Certificate, originalCookies []*http.Cookie, originalCSRF string) {
	t.Helper()
	owner, err := features.Sessions()
	if err != nil || len(originalCookies) != 1 || originalCSRF == "" {
		t.Fatal("genuine password signin did not deliver session and synchronizer custody")
	}
	sessionAttributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	csrfAttributes, err := c.HTTPSession.Refresh.CSRFCookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	native := func(cookies []*http.Cookie) session.SessionSpec {
		t.Helper()
		var token session.Token
		for _, cookie := range cookies {
			if cookie.Name == sessionAttributes.Name {
				token, err = session.ParseToken(cookie.Value)
				if err != nil {
					t.Fatal("invalid issued session cookie")
				}
			}
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("issued cookie lacks native credential custody")
		}
		current, err := owner.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil || !current.Authenticated {
			t.Fatal("issued cookie does not authenticate with the native owner")
		}
		spec, err := current.Session.Bindings()
		if err != nil {
			t.Fatal("native session bindings unavailable")
		}
		return spec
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
			t.Fatal("native session HTTPS request failed", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("session response cleanup, bound or cache protection failed")
		}
		for _, cookie := range append(append([]*http.Cookie{}, cookies...), response.Cookies()...) {
			if cookie.Value != "" && bytes.Contains(payload, []byte(cookie.Value)) {
				t.Fatal("session response exposed cookie custody in JSON")
			}
		}
		if csrf != "" && bytes.Contains(payload, []byte(csrf)) {
			t.Fatal("session response exposed synchronizer custody in JSON")
		}
		return response, payload
	}
	read := func(cookies []*http.Cookie) (sessionhttp.GetResponse, uint64) {
		t.Helper()
		response, payload := invoke(http.MethodGet, "/v1/session/get", "", "", cookies, nil)
		var current sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &current) != nil || len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("ordinary session read failed or mutated cookie state", response.StatusCode)
		}
		if !current.Authenticated {
			if current.Session != nil || current.Principal != nil || response.Header.Get("X-Session-Version") != "" {
				t.Fatal("denied old credential disclosed authenticated metadata")
			}
			return current, 0
		}
		version, err := strconv.ParseUint(response.Header.Get("X-Session-Version"), 10, 64)
		if err != nil || version == 0 || response.Header.Get("X-Session-Version") != strconv.FormatUint(version, 10) || current.Session == nil {
			t.Fatal("authenticated session read lacks a safe decimal current version")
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
			t.Fatal("refresh did not return its safe JSON result")
		}
		return response, result
	}

	initial, version := read(originalCookies)
	original := native(originalCookies)
	if !initial.Authenticated || version != original.Version || initial.NeedsRefresh || initial.RefreshEligibleAt == nil || original.Remember.Choice() != session.PersistentSession || originalCookies[0].MaxAge <= 0 {
		t.Fatal("fresh native password session lacks the original persistent refresh policy")
	}
	// The shared router rejects a foreign Origin before the refresh handler and
	// therefore uses its uniform, credential-free transport denial envelope.
	foreignRequest, err := json.Marshal(map[string]uint64{"expectedVersion": version})
	if err != nil {
		t.Fatal(err)
	}
	foreign, _ := invoke(http.MethodPost, "/v1/session/refresh", "https://foreign.example", originalCSRF, originalCookies, foreignRequest)
	if foreign.StatusCode != http.StatusForbidden || foreign.Header.Get("Access-Control-Allow-Origin") != "" || len(foreign.Header.Values("Set-Cookie")) != 0 || !reflect.DeepEqual(native(originalCookies), original) {
		t.Fatal("foreign origin reached protected refresh or received a browser grant", foreign.StatusCode)
	}
	for _, rejected := range []struct {
		name, code string
		version    uint64
	}{
		{name: "stale version", code: "stale_version", version: version + 1},
		{name: "not yet eligible", code: "refresh_deferred", version: version},
	} {
		response, result := refresh(originalCookies, originalCSRF, origin, rejected.version)
		if response.StatusCode != http.StatusConflict || result.Error != rejected.code || result.CommitOutcome != "none" || result.Version != 0 || len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal(rejected.name, "refresh did not fail closed", response.StatusCode, result.Error)
		}
		if !reflect.DeepEqual(native(originalCookies), original) {
			t.Fatal(rejected.name, "refresh changed the authoritative session")
		}
	}

	// The native RememberPolicy minimum is one minute. Await genuine eligibility
	// rather than replacing trusted clocks or rewriting persisted authority.
	timer := time.NewTimer(time.Until(*initial.RefreshEligibleAt) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("genuine refresh eligibility exceeded the journey budget")
	}
	eligible, currentVersion := read(originalCookies)
	if !eligible.Authenticated || !eligible.NeedsRefresh || currentVersion != version {
		t.Fatal("ordinary reads changed the session or failed to expose native eligibility")
	}
	if assertExternalSessionCookieRefresh(t, ctx, certificate, origin, originalCookies[0], originalCSRF, eligible, version) {
		if retired, _ := read(originalCookies); retired.Authenticated {
			t.Fatal("original cookie still authenticated after external refresh")
		}
		return
	}
	response, result := refresh(originalCookies, originalCSRF, origin, version)
	if response.StatusCode != http.StatusOK || result.Error != "" || result.CommitOutcome != "committed" || result.CommandID == "" || result.Version != version+1 || len(response.Cookies()) != 2 {
		t.Fatal("eligible native refresh did not commit and deliver exactly two replacement cookies", response.StatusCode, result.Error, result.CommitOutcome)
	}
	var nextCookie, nextCSRF *http.Cookie
	for _, cookie := range response.Cookies() {
		var expected http.Cookie
		switch cookie.Name {
		case sessionAttributes.Name:
			nextCookie = cookie
			expected = sessionAttributes
		case csrfAttributes.Name:
			nextCSRF = cookie
			expected = csrfAttributes
		default:
			t.Fatal("refresh delivered an unrelated cookie")
		}
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.Partitioned || cookie.SameSite != expected.SameSite || cookie.MaxAge <= 0 || cookie.MaxAge > originalCookies[0].MaxAge || cookie.Expires.After(initial.Session.AbsoluteExpiresAt) {
			t.Fatal("replacement cookie weakened scope or renewed persistent lifetime")
		}
	}
	if nextCookie == nil || nextCSRF == nil || !nextCookie.HttpOnly || nextCSRF.HttpOnly || nextCookie.Value == originalCookies[0].Value || nextCSRF.Value == originalCSRF {
		t.Fatal("refresh failed to rotate distinct session and readable synchronizer custody")
	}
	if _, err := session.ParseToken(nextCookie.Value); err != nil {
		t.Fatal("replacement session cookie is malformed")
	}
	if _, err := session.ParseCSRFToken(nextCSRF.Value); err != nil {
		t.Fatal("replacement synchronizer cookie is malformed")
	}
	replacements := response.Cookies()
	nextRead, nextVersion := read(replacements)
	if !nextRead.Authenticated || nextVersion != result.Version || nextRead.Session.ID != initial.Session.ID || nextRead.Principal == nil || !reflect.DeepEqual(nextRead.Principal, initial.Principal) || !nextRead.Session.AbsoluteExpiresAt.Equal(initial.Session.AbsoluteExpiresAt) || !nextRead.Session.IssuedAt.Equal(initial.Session.IssuedAt) {
		t.Fatal("replacement credential changed subject, issuance or absolute expiry")
	}
	next := native(replacements)
	beforeAuthority, beforeErr := original.Authority.Bindings()
	afterAuthority, afterErr := next.Authority.Bindings()
	beforeAuthority.Session.Version = next.Version
	if beforeErr != nil || afterErr != nil || !reflect.DeepEqual(beforeAuthority, afterAuthority) || next.Remember != original.Remember || !reflect.DeepEqual(next.Authentication, original.Authentication) || next.FamilyID != original.FamilyID || next.FamilyVersion != original.FamilyVersion || !next.LastActivityAt.After(original.LastActivityAt) {
		t.Fatal("native refresh changed original authentication, remember choice or non-session authority")
	}
	if retired, _ := read(originalCookies); retired.Authenticated {
		t.Fatal("retired original credential remained usable after refresh")
	}
	response, denied := refresh(replacements, originalCSRF, origin, result.Version)
	if response.StatusCode != http.StatusForbidden || denied.Error != "origin_or_csrf_denied" || len(response.Header.Values("Set-Cookie")) != 0 || !reflect.DeepEqual(native(replacements), next) {
		t.Fatal("original synchronizer retained authority over the replacement session")
	}
	response, denied = refresh(replacements, nextCSRF.Value, origin, version)
	if response.StatusCode != http.StatusConflict || denied.Error != "stale_version" || len(response.Header.Values("Set-Cookie")) != 0 || !reflect.DeepEqual(native(replacements), next) {
		t.Fatal("replacement synchronizer did not bind refresh to the current version")
	}
	response, payload := invoke(http.MethodPost, "/v1/session/signout", origin, nextCSRF.Value, replacements, []byte("{}"))
	var signedOut sessionhttp.SignOutResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &signedOut) != nil || !signedOut.SignedOut || signedOut.CommitOutcome != "committed" {
		t.Fatal("replacement synchronizer could not sign out its committed session", response.StatusCode)
	}
	cleared := make(map[string]bool, 2)
	for _, cookie := range response.Cookies() {
		if cookie.Value != "" || cookie.MaxAge >= 0 || !cookie.Secure || cookie.Path != "/" || cookie.Domain != "" || cleared[cookie.Name] {
			t.Fatal("signout did not clear only the two exact host cookie scopes")
		}
		cleared[cookie.Name] = true
	}
	if len(cleared) != 2 || !cleared[sessionAttributes.Name] || !cleared[csrfAttributes.Name] {
		t.Fatal("signout retained a browser refresh cookie")
	}
	if signedOut, _ := read(replacements); signedOut.Authenticated {
		t.Fatal("signed-out replacement credential still authenticated")
	}
}
