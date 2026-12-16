//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresPhoneOTPSessionRefreshHTTPS(t *testing.T) {
	for _, test := range []struct {
		name, mode   string
		phone, email bool
	}{
		{name: "browser", mode: "browser", phone: true},
		{name: "persistent", mode: "persistent", phone: true},
		{name: "default-denied", mode: "persistent"},
		{name: "email-only-denied", mode: "persistent", email: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, phoneEnrollment: true, phoneOTP: test.mode,
				phoneOTPRefreshCheck: true, phoneOTPSessionRefresh: test.phone, emailOTPSessionRefresh: test.email,
			}, true)
		})
	}
}

func proveReferencePhoneOTPRefresh(t *testing.T, ctx context.Context, features reference.FeatureSet, client *http.Client, base, origin string, csrfCookiePolicy session.CSRFCookiePolicy, original []*http.Cookie, proof, sessionID string, remember, selected bool) {
	t.Helper()
	owner, err := features.Sessions()
	if err != nil || len(original) != 1 || proof == "" {
		t.Fatal("genuine phone OTP signin did not deliver original session and synchronizer custody")
	}
	native := func(cookie *http.Cookie) session.Session {
		t.Helper()
		token, err := session.ParseToken(cookie.Value)
		if err != nil {
			t.Fatal("invalid original or replacement phone OTP cookie")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("phone OTP cookie lacks native credential custody")
		}
		read, err := owner.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil || !read.Authenticated {
			t.Fatal("native reader denied an expected active phone OTP session")
		}
		return read.Session
	}
	call := func(method, path, csrf string, cookies []*http.Cookie, body []byte, result any) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal("could not construct phone OTP refresh fixture request")
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", origin)
			req.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal("phone OTP refresh HTTPS request failed")
		}
		raw, readErr := io.ReadAll(io.LimitReader(res.Body, 16385))
		closeErr := res.Body.Close()
		if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || readErr != nil || closeErr != nil || len(raw) > 16384 ||
			res.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(raw, result) != nil {
			t.Fatal("phone OTP refresh response lost verified HTTPS, cleanup, bounds or safe JSON")
		}
		for _, group := range [][]*http.Cookie{cookies, res.Cookies()} {
			for _, cookie := range group {
				if cookie.Value != "" && bytes.Contains(raw, []byte(cookie.Value)) {
					t.Fatal("phone OTP refresh response disclosed cookie custody outside Set-Cookie")
				}
			}
		}
		if csrf != "" && bytes.Contains(raw, []byte(csrf)) {
			t.Fatal("phone OTP refresh response disclosed synchronizer custody in JSON")
		}
		return res
	}
	read := func(cookies []*http.Cookie) sessionhttp.GetResponse {
		t.Helper()
		var result sessionhttp.GetResponse
		r := call(http.MethodGet, "/v1/session/get", "", cookies, nil, &result)
		if r.StatusCode != http.StatusOK || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("ordinary phone OTP session read failed or delivered custody", r.StatusCode)
		}
		if !result.Authenticated && (result.Session != nil || result.Principal != nil || r.Header.Get("X-Session-Version") != "") {
			t.Fatal("retired phone OTP cookie disclosed authenticated metadata")
		}
		return result
	}
	logout := func(cookies []*http.Cookie, csrf string) {
		t.Helper()
		var result sessionhttp.SignOutResponse
		r := call(http.MethodPost, "/v1/session/signout", csrf, cookies, []byte("{}"), &result)
		if r.StatusCode != http.StatusOK || !result.SignedOut || result.CommitOutcome != "committed" || read(cookies).Authenticated {
			t.Fatal("phone OTP cookie and synchronizer could not revoke their native session")
		}
		csrfScope, err := csrfCookiePolicy.DeletionAttributes()
		if err != nil {
			t.Fatal("invalid phone OTP logout synchronizer scope")
		}
		cleared := make(map[string]bool, 2)
		for _, cookie := range r.Cookies() {
			if cookie.Value != "" || cookie.MaxAge >= 0 || !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cleared[cookie.Name] {
				t.Fatal("phone OTP logout did not clear exact host-cookie custody")
			}
			cleared[cookie.Name] = true
		}
		if !cleared[original[0].Name] || len(cleared) != 2 || !cleared[csrfScope.Name] {
			t.Fatal("phone OTP logout retained session or synchronizer cookies")
		}
	}

	originalRecord := native(original[0])
	before, err := originalRecord.Bindings()
	otpBefore, otpErr := originalRecord.OTPAuthentication().Bindings()
	csrfBefore, csrfErr := originalRecord.CSRFState().Bindings()
	authorityBefore, authorityErr := before.Authority.Bindings()
	life, lifeErr := originalRecord.Lifetime(before.LastActivityAt)
	rememberPolicy, rememberErr := before.Remember.Bindings()
	choice := session.BrowserSession
	if remember {
		choice = session.PersistentSession
	}
	if err != nil || otpErr != nil || csrfErr != nil || authorityErr != nil || lifeErr != nil || rememberErr != nil || before.SessionID != sessionID ||
		before.Authentication.Kind != session.AuthenticationOTP || otpBefore.IdentifierKind != identity.IdentifierPhone ||
		authorityBefore.Factor.Present || originalRecord.MFAAuthentication() != (session.MFAAuthentication{}) ||
		before.Remember.Choice() != choice || csrfBefore.Binding != (session.CSRFBinding{TenantID: before.TenantID, SessionID: before.SessionID, SessionVersion: before.Version}) {
		t.Fatal("genuine phone OTP signin lost verified-phone, remember or exact synchronizer provenance")
	}
	assertPersistence := func(cookie *http.Cookie) {
		t.Helper()
		if !remember {
			if cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
				t.Fatal("phone OTP browser custody gained persistence")
			}
			return
		}
		if cookie.MaxAge <= 0 || cookie.MaxAge > int(rememberPolicy.AbsoluteTTL/time.Second) || cookie.Expires.IsZero() || !cookie.Expires.After(time.Now()) || cookie.Expires.After(life.AbsoluteExpiresAt) || life.AbsoluteExpiresAt.Sub(cookie.Expires) >= 2*time.Second {
			t.Fatal("phone OTP persistent cookie lost persistence or exceeded its original native absolute cap")
		}
	}
	assertPersistence(original[0])
	initial := read(original)
	if !initial.Authenticated || initial.Session == nil || initial.Session.ID != sessionID || initial.RefreshEligibleAt == nil || initial.NeedsRefresh ||
		!initial.RefreshEligibleAt.Equal(before.LastActivityAt.Add(rememberPolicy.RefreshAfter)) ||
		!initial.Session.AbsoluteExpiresAt.Equal(before.IssuedAt.Add(rememberPolicy.AbsoluteTTL)) || !initial.Session.AbsoluteExpiresAt.Equal(life.AbsoluteExpiresAt) {
		t.Fatal("fresh phone OTP session lacked its original native refresh deadline")
	}
	body, err := json.Marshal(map[string]uint64{"expectedVersion": before.Version})
	if err != nil {
		t.Fatal(err)
	}
	if selected {
		var early sessionhttp.RefreshResponse
		r := call(http.MethodPost, "/v1/session/refresh", proof, original, body, &early)
		if r.StatusCode != http.StatusConflict || early.Error != "refresh_deferred" || early.CommitOutcome != "none" ||
			early.CommandID != "" || early.Version != 0 || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" ||
			!reflect.DeepEqual(native(original[0]), originalRecord) {
			t.Fatal("early phone OTP refresh bypassed native eligibility or changed custody", r.StatusCode)
		}
	}

	// ResolveRememberPolicy has a one-minute refresh floor. Wait for the real
	// eligibility deadline; do not seed authentication or alter stored clocks.
	timer := time.NewTimer(time.Until(*initial.RefreshEligibleAt) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("native phone OTP refresh deadline exceeded the fixture budget")
	}
	eligible := read(original)
	if !eligible.Authenticated || !eligible.NeedsRefresh || !reflect.DeepEqual(native(original[0]), originalRecord) {
		t.Fatal("ordinary phone OTP reads changed native state or failed to expose eligibility")
	}
	var refreshed sessionhttp.RefreshResponse
	r := call(http.MethodPost, "/v1/session/refresh", proof, original, body, &refreshed)
	if !selected {
		if r.StatusCode != http.StatusServiceUnavailable || refreshed.Error != "unavailable" || refreshed.CommitOutcome == "committed" ||
			refreshed.Version != 0 || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" ||
			!reflect.DeepEqual(native(original[0]), originalRecord) || !read(original).Authenticated {
			t.Fatal("unselected phone OTP refresh changed authority or delivered custody", r.StatusCode)
		}
		logout(original, proof)
		return
	}
	if r.StatusCode != http.StatusOK || refreshed.Error != "" || refreshed.CommitOutcome != "committed" ||
		refreshed.Version != before.Version+1 || refreshed.CommandID == "" || len(r.Cookies()) != 2 || r.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("eligible phone OTP refresh did not commit one successor", r.StatusCode, refreshed.Error, refreshed.CommitOutcome)
	}
	var cookie, csrf *http.Cookie
	csrfCookieScope, err := csrfCookiePolicy.DeletionAttributes()
	if err != nil {
		t.Fatal("invalid configured refresh synchronizer cookie scope")
	}
	for _, current := range r.Cookies() {
		var sameSite http.SameSite
		switch current.Name {
		case original[0].Name:
			cookie = current
			sameSite = original[0].SameSite
		case csrfCookieScope.Name:
			csrf = current
			sameSite = csrfCookieScope.SameSite
		default:
			t.Fatal("phone OTP rotation issued an unexpected cookie")
		}
		if !current.Secure || current.Domain != "" || current.Path != "/" || current.SameSite != sameSite || current.Partitioned {
			t.Fatal("phone OTP rotation weakened host-cookie scope")
		}
		assertPersistence(current)
		if remember && current.MaxAge >= original[0].MaxAge {
			t.Fatal("phone OTP rotation did not decrease remaining persistent cookie lifetime")
		}
	}
	if cookie == nil || csrf == nil || !cookie.HttpOnly || csrf.HttpOnly || cookie.Value == original[0].Value || csrf.Value == "" || csrf.Value == proof {
		t.Fatal("phone OTP rotation did not replace both forms of custody")
	}
	nextRecord := native(cookie)
	after, err := nextRecord.Bindings()
	otpAfter, otpErr := nextRecord.OTPAuthentication().Bindings()
	csrfAfter, csrfErr := nextRecord.CSRFState().Bindings()
	authorityAfter, authorityErr := after.Authority.Bindings()
	afterLife, lifeErr := nextRecord.Lifetime(after.LastActivityAt)
	if err != nil || otpErr != nil || csrfErr != nil || authorityErr != nil || lifeErr != nil || otpBefore != otpAfter || after.Authentication != before.Authentication ||
		after.Remember != before.Remember || !afterLife.AbsoluteExpiresAt.Equal(life.AbsoluteExpiresAt) || !after.IssuedAt.Equal(before.IssuedAt) ||
		after.SessionID != before.SessionID || after.FamilyID != before.FamilyID || after.FamilyVersion != before.FamilyVersion ||
		after.TenantID != before.TenantID || after.UserID != before.UserID || after.Audience != before.Audience || after.Version != before.Version+1 || !after.LastActivityAt.After(before.LastActivityAt) {
		t.Fatal("phone OTP refresh renewed original lifetime or substituted authentication provenance")
	}
	wantAuthority := authorityBefore
	wantAuthority.Session.Version++
	if authorityAfter != wantAuthority || nextRecord.MFAAuthentication() != (session.MFAAuthentication{}) {
		t.Fatal("phone OTP refresh substituted authority or single-factor provenance")
	}
	if csrfAfter.Binding != (session.CSRFBinding{TenantID: after.TenantID, SessionID: after.SessionID, SessionVersion: after.Version}) ||
		csrfAfter.KeyVersion != csrfBefore.KeyVersion || csrfAfter.Digest == csrfBefore.Digest {
		t.Fatal("phone OTP successor lost its new exact-version synchronizer binding")
	}
	if read(original).Authenticated {
		t.Fatal("retired phone OTP cookie still authenticated")
	}
	var retired sessionhttp.RefreshResponse
	r = call(http.MethodPost, "/v1/session/refresh", proof, original, body, &retired)
	if r.StatusCode != http.StatusUnauthorized || retired.Error != "unauthenticated" || retired.CommitOutcome != "none" ||
		retired.CommandID != "" || retired.Version != 0 || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || !reflect.DeepEqual(native(cookie), nextRecord) {
		t.Fatal("retired phone OTP cookie retained refresh authority or changed its successor", r.StatusCode)
	}
	replacement := []*http.Cookie{cookie, csrf}
	current := read(replacement)
	if !current.Authenticated || current.Session == nil || current.Session.ID != sessionID ||
		!current.Session.IssuedAt.Equal(initial.Session.IssuedAt) || !current.Session.AbsoluteExpiresAt.Equal(initial.Session.AbsoluteExpiresAt) || current.NeedsRefresh {
		t.Fatal("phone OTP successor was not readable with its original lifetime")
	}
	body, err = json.Marshal(map[string]uint64{"expectedVersion": after.Version})
	if err != nil {
		t.Fatal(err)
	}
	var staleProof sessionhttp.RefreshResponse
	r = call(http.MethodPost, "/v1/session/refresh", proof, replacement, body, &staleProof)
	if r.StatusCode != http.StatusForbidden || staleProof.Error != "origin_or_csrf_denied" || staleProof.CommitOutcome != "none" ||
		staleProof.CommandID != "" || staleProof.Version != 0 || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" ||
		!reflect.DeepEqual(native(cookie), nextRecord) {
		t.Fatal("old phone OTP synchronizer had authority over its successor", r.StatusCode)
	}
	logout(replacement, csrf.Value)
	var signedOut sessionhttp.RefreshResponse
	r = call(http.MethodPost, "/v1/session/refresh", csrf.Value, replacement, body, &signedOut)
	if r.StatusCode != http.StatusUnauthorized || signedOut.Error != "unauthenticated" || signedOut.CommitOutcome != "none" ||
		signedOut.CommandID != "" || signedOut.Version != 0 || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("signed-out phone OTP successor retained refresh authority", r.StatusCode)
	}
}
