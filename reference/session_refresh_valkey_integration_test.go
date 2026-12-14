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

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferenceServerNativeSessionRefreshValkey(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, sessionRefreshValkey: true, sessionCache: newReferenceSessionCacheProof(t),
	})
}

func proveReferenceSessionRefreshValkey(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, user identity.UserID, originalCookies []*http.Cookie, originalCSRF string, cache *referenceSessionCacheProof) {
	t.Helper()
	owner, err := features.Sessions()
	if err != nil || cache == nil || len(originalCookies) != 1 || originalCSRF == "" {
		t.Fatal("cache/refresh proof requires genuine persistent signin custody")
	}
	sessionAttributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	csrfAttributes, err := c.HTTPSession.Refresh.CSRFCookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	credentialRequest := func(cookies []*http.Cookie) session.GetRequest {
		t.Helper()
		for _, cookie := range cookies {
			if cookie.Name != sessionAttributes.Name {
				continue
			}
			token, err := session.ParseToken(cookie.Value)
			if err != nil {
				t.Fatal("issued session cookie is malformed")
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				t.Fatal("issued session cookie lacks credential custody")
			}
			return session.GetRequest{TenantID: otpTenant, Credential: credential}
		}
		t.Fatal("genuine signin did not deliver the selected session cookie")
		return session.GetRequest{}
	}
	invoke := func(method, path, csrf string, cookies []*http.Cookie, body []byte) (*http.Response, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("actual cache/refresh HTTPS request failed")
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("cache/refresh response exceeded its bound or lost response protection")
		}
		for _, cookie := range append(append([]*http.Cookie{}, cookies...), response.Cookies()...) {
			if cookie.Value != "" && bytes.Contains(payload, []byte(cookie.Value)) {
				t.Fatal("cache/refresh JSON exposed cookie custody")
			}
		}
		if csrf != "" && bytes.Contains(payload, []byte(csrf)) {
			t.Fatal("cache/refresh JSON exposed synchronizer custody")
		}
		return response, payload
	}
	read := func(cookies []*http.Cookie) (sessionhttp.GetResponse, uint64) {
		t.Helper()
		response, payload := invoke(http.MethodGet, "/v1/session/get", "", cookies, nil)
		var result sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &result) != nil || len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("ordinary cache-selected read failed or changed cookie state")
		}
		if !result.Authenticated {
			if result.Principal != nil || result.Session != nil || response.Header.Get("X-Session-Version") != "" {
				t.Fatal("denied predecessor disclosed authenticated metadata")
			}
			return result, 0
		}
		version, err := strconv.ParseUint(response.Header.Get("X-Session-Version"), 10, 64)
		if err != nil || version == 0 || response.Header.Get("X-Session-Version") != strconv.FormatUint(version, 10) || result.Session == nil || result.Principal == nil || result.Principal.UserID != user || string(result.Principal.TenantID) != otpTenant {
			t.Fatal("ordinary cache-selected read changed the original subject or version")
		}
		return result, version
	}
	refresh := func(cookies []*http.Cookie, csrf string, version uint64) (*http.Response, sessionhttp.RefreshResponse) {
		t.Helper()
		body, err := json.Marshal(map[string]uint64{"expectedVersion": version})
		if err != nil {
			t.Fatal(err)
		}
		response, payload := invoke(http.MethodPost, "/v1/session/refresh", csrf, cookies, body)
		var result sessionhttp.RefreshResponse
		if json.Unmarshal(payload, &result) != nil {
			t.Fatal("actual refresh response is malformed")
		}
		return response, result
	}
	await := func(deadline time.Time) {
		t.Helper()
		timer := time.NewTimer(time.Until(deadline) + 50*time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal("genuine session deadline exceeded the journey budget")
		}
	}

	originalRequest := credentialRequest(originalCookies)
	first, err := owner.Get(ctx, originalRequest)
	if err != nil || !first.Authenticated || first.ValidateAt(time.Now()) != nil {
		t.Fatal("genuine password signin lacks admitted session custody")
	}
	original, err := first.Session.Bindings()
	if err != nil || original.Remember.Choice() != session.PersistentSession || originalCookies[0].MaxAge <= 0 {
		t.Fatal("cache/refresh fixture did not retain the original persistent choice")
	}
	initial, version := read(originalCookies)
	if !initial.Authenticated || initial.RefreshEligibleAt == nil || version != original.Version {
		t.Fatal("ordinary read lost the native refresh eligibility")
	}

	// RememberPolicy requires a real one-minute minimum. Rewarm only after
	// eligibility, so the predecessor projection remains live during rotation.
	await(*initial.RefreshEligibleAt)
	before := cache.reads.Load()
	warmed, err := owner.Get(ctx, originalRequest)
	if err != nil || !warmed.Authenticated || !warmed.NeedsRefresh || warmed.ValidateAt(time.Now()) != nil || cache.reads.Load() <= before {
		t.Fatal("eligible predecessor was not warmed from current primary authority")
	}
	predecessorDeadline := warmed.ValidUntil()
	warmedSession, err := warmed.Session.Bindings()
	if err != nil {
		t.Fatal("warm predecessor lost its native session metadata")
	}
	before = cache.reads.Load()
	eligible, eligibleVersion := read(originalCookies)
	if !eligible.Authenticated || !eligible.NeedsRefresh || eligibleVersion != version || cache.reads.Load() != before {
		t.Fatal("eligible predecessor HTTP read did not use its warm projection")
	}

	response, rotated := refresh(originalCookies, originalCSRF, version)
	if response.StatusCode != http.StatusOK || rotated.Error != "" || rotated.CommitOutcome != "committed" || rotated.CommandID == "" || rotated.Version != version+1 || len(response.Cookies()) != 2 || cache.reads.Load() <= before {
		t.Fatal("warm ordinary projection displaced primary-owned refresh", response.StatusCode, rotated.Error)
	}
	var successorCookie, successorCSRF *http.Cookie
	for _, cookie := range response.Cookies() {
		var expected http.Cookie
		switch cookie.Name {
		case sessionAttributes.Name:
			successorCookie, expected = cookie, sessionAttributes
		case csrfAttributes.Name:
			successorCSRF, expected = cookie, csrfAttributes
		default:
			t.Fatal("native refresh delivered an unrelated cookie")
		}
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.Partitioned || cookie.SameSite != expected.SameSite || cookie.MaxAge <= 0 || cookie.MaxAge > originalCookies[0].MaxAge || cookie.Expires.After(initial.Session.AbsoluteExpiresAt) {
			t.Fatal("native refresh weakened cookie scope or renewed persistent lifetime")
		}
	}
	if successorCookie == nil || successorCSRF == nil || !successorCookie.HttpOnly || successorCSRF.HttpOnly || successorCookie.Value == originalCookies[0].Value || successorCSRF.Value == originalCSRF {
		t.Fatal("native refresh failed to replace both credential and synchronizer")
	}
	if _, err := session.ParseCSRFToken(successorCSRF.Value); err != nil {
		t.Fatal("native refresh delivered malformed synchronizer custody")
	}
	successorCookies := response.Cookies()
	before = cache.reads.Load()
	successorAdmission, err := owner.Get(ctx, credentialRequest(successorCookies))
	if err != nil || !successorAdmission.Authenticated || successorAdmission.ValidateAt(time.Now()) != nil || cache.reads.Load() <= before {
		t.Fatal("successor did not obtain its own primary admission before cache fill")
	}
	successor, err := successorAdmission.Session.Bindings()
	originalAuthority, originalAuthorityErr := original.Authority.Bindings()
	successorAuthority, successorAuthorityErr := successor.Authority.Bindings()
	originalAuthority.Session.Version = successor.Version
	if err != nil || originalAuthorityErr != nil || successorAuthorityErr != nil || !reflect.DeepEqual(originalAuthority, successorAuthority) || successor.Remember != original.Remember || !reflect.DeepEqual(successor.Authentication, original.Authentication) || successor.FamilyID != original.FamilyID || successor.FamilyVersion != original.FamilyVersion || successor.Version != rotated.Version || !successor.LastActivityAt.After(original.LastActivityAt) {
		t.Fatal("successor projection changed original remember, authentication or non-session authority")
	}
	before = cache.reads.Load()
	next, nextVersion := read(successorCookies)
	if !next.Authenticated || nextVersion != rotated.Version || next.Session.ID != initial.Session.ID || !reflect.DeepEqual(next.Principal, initial.Principal) || !next.Session.IssuedAt.Equal(initial.Session.IssuedAt) || !next.Session.AbsoluteExpiresAt.Equal(initial.Session.AbsoluteExpiresAt) || cache.reads.Load() != before {
		t.Fatal("successor ordinary read did not preserve original identity/lifetime through its warm cache")
	}

	before = cache.reads.Load()
	response, denied := refresh(originalCookies, originalCSRF, version)
	if response.StatusCode != http.StatusUnauthorized || denied.Error != "unauthenticated" || denied.CommitOutcome != "none" || denied.CommandID != "" || denied.Version != 0 || len(response.Header.Values("Set-Cookie")) != 0 || cache.reads.Load() <= before {
		t.Fatal("retired predecessor cache granted authoritative refresh")
	}
	retained, err := owner.Get(ctx, originalRequest)
	if err != nil {
		t.Fatal("retired predecessor ordinary read failed instead of remaining bounded")
	}
	if retained.Authenticated {
		retainedSession, err := retained.Session.Bindings()
		if err != nil || !retained.ValidUntil().Equal(predecessorDeadline) || !reflect.DeepEqual(retainedSession, warmedSession) || retained.ValidateAt(time.Now()) != nil {
			t.Fatal("retired predecessor projection renewed its original admission deadline")
		}
		before = cache.reads.Load()
		if current, currentVersion := read(originalCookies); !current.Authenticated || currentVersion != version || cache.reads.Load() != before {
			t.Fatal("retained predecessor was not the original bounded cache projection")
		}
		await(predecessorDeadline)
		before = cache.reads.Load()
		if current, _ := read(originalCookies); current.Authenticated || cache.reads.Load() <= before {
			t.Fatal("retired predecessor survived its original deadline or regained primary admission")
		}
	} else if current, _ := read(originalCookies); current.Authenticated {
		t.Fatal("immediately invalidated predecessor regained ordinary admission")
	}
}
