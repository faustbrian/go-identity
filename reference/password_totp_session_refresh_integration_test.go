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

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresPasswordTOTPSessionRefreshHTTPS(t *testing.T) {
	for _, test := range []struct {
		name                 string
		persistent, selected bool
	}{
		{name: "browser", selected: true},
		{name: "persistent", persistent: true, selected: true},
		{name: "default-denied", persistent: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
				passwordTOTPRefreshCheck: true, passwordTOTPSessionRefresh: test.selected,
				passwordTOTPPersistent: test.persistent,
			}, true)
		})
	}
}

// Continue the real enrollment and password/TOTP completion journey with its
// original cookie and synchronizer. Neither session authority nor its clocks
// are manufactured to make the rotation eligible.
func proveReferencePasswordTOTPSessionRefresh(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, client *http.Client, base, origin string, factor mfa.FactorID, original []*http.Cookie, proof, sessionID string) {
	t.Helper()
	c := f.config
	owner, err := features.Sessions()
	if err != nil || len(original) != 1 || proof == "" || c.HTTPSession == nil || c.HTTPSession.Refresh == nil {
		t.Fatal("password TOTP refresh requires genuine completed browser custody and the composed refresh owner")
	}
	native := func(cookie *http.Cookie) session.Session {
		t.Helper()
		token, err := session.ParseToken(cookie.Value)
		if err != nil {
			t.Fatal("invalid password TOTP session cookie")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("password TOTP cookie lacks native credential custody")
		}
		current, err := owner.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil || !current.Authenticated {
			t.Fatal("native reader denied an expected active password TOTP session")
		}
		return current.Session
	}
	call := func(method, path, csrf string, cookies []*http.Cookie, body []byte, result any) *http.Response {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal("could not construct password TOTP session request")
		}
		if method == http.MethodPost {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("password TOTP session HTTPS request failed")
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || readErr != nil || closeErr != nil || len(payload) > 16384 ||
			response.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(payload, result) != nil {
			t.Fatal("password TOTP response lost verified HTTPS, bounded cleanup or safe JSON")
		}
		for _, group := range [][]*http.Cookie{cookies, response.Cookies()} {
			for _, cookie := range group {
				if cookie.Value != "" && bytes.Contains(payload, []byte(cookie.Value)) {
					t.Fatal("password TOTP response disclosed cookie custody in JSON")
				}
			}
		}
		if csrf != "" && bytes.Contains(payload, []byte(csrf)) {
			t.Fatal("password TOTP response disclosed synchronizer custody in JSON")
		}
		return response
	}
	read := func(cookies []*http.Cookie) (sessionhttp.GetResponse, uint64) {
		t.Helper()
		var result sessionhttp.GetResponse
		response := call(http.MethodGet, "/v1/session/get", "", cookies, nil, &result)
		if response.StatusCode != http.StatusOK || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("ordinary password TOTP read failed or delivered credentials", response.StatusCode)
		}
		if !result.Authenticated {
			if result.Principal != nil || result.Session != nil || response.Header.Get("X-Session-Version") != "" {
				t.Fatal("retired password TOTP cookie disclosed authenticated metadata")
			}
			return result, 0
		}
		version, err := strconv.ParseUint(response.Header.Get("X-Session-Version"), 10, 64)
		if err != nil || version == 0 || response.Header.Get("X-Session-Version") != strconv.FormatUint(version, 10) || result.Session == nil || result.Principal == nil {
			t.Fatal("password TOTP read lost the exact native session version")
		}
		return result, version
	}
	refresh := func(cookies []*http.Cookie, csrf string, version uint64) (*http.Response, sessionhttp.RefreshResponse) {
		t.Helper()
		body, err := json.Marshal(map[string]uint64{"expectedVersion": version})
		if err != nil {
			t.Fatal(err)
		}
		var result sessionhttp.RefreshResponse
		response := call(http.MethodPost, "/v1/session/refresh", csrf, cookies, body, &result)
		return response, result
	}
	assertNoDelivery := func(response *http.Response, result sessionhttp.RefreshResponse) {
		t.Helper()
		if result.Version != 0 || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("denied password TOTP refresh delivered successor authority")
		}
	}

	originalRecord := native(original[0])
	before, err := originalRecord.Bindings()
	mfaBefore, mfaErr := originalRecord.MFAAuthentication().Bindings()
	csrfBefore, csrfErr := originalRecord.CSRFState().Bindings()
	authorityBefore, authorityErr := before.Authority.Bindings()
	remember, rememberErr := before.Remember.Bindings()
	life, lifeErr := originalRecord.Lifetime(before.LastActivityAt)
	choice := session.BrowserSession
	if f.passwordTOTPPersistent {
		choice = session.PersistentSession
	}
	if err != nil || mfaErr != nil || csrfErr != nil || authorityErr != nil || rememberErr != nil || lifeErr != nil || before.SessionID != sessionID ||
		before.Authentication.Kind != session.AuthenticationVerified || before.Authentication.Proof.Method != "password" ||
		before.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || before.Authentication.Proof.Assurance != auth.AssuranceSingleFactor ||
		mfaBefore.Method != "totp" || mfaBefore.FactorID != string(factor) || mfaBefore.Remember != remember || before.Remember.Choice() != choice ||
		!authorityBefore.Factor.Present || authorityBefore.Factor.Binding.Version != mfaBefore.FactorAuthorityVersion || authorityBefore.Passkey.Present || authorityBefore.Organization.Present ||
		csrfBefore.Binding != (session.CSRFBinding{TenantID: before.TenantID, SessionID: before.SessionID, SessionVersion: before.Version}) {
		t.Fatal("genuine password TOTP source lost original primary, enrolled factor, authority, remember or synchronizer provenance")
	}
	// Read the actually enrolled factor, not a guessed version or a newly
	// constructed MFA projection. Rotation must not advance TOTP replay state.
	factorSnapshot := func() [4]string {
		t.Helper()
		var snapshot [4]string
		err := f.pool.Raw().QueryRow(ctx, `SELECT t.enrollment_version::text,a.version::text,t.row_version::text,t.last_step::text
FROM identity_mfa.totp_factors t JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id)
WHERE t.tenant_id=$1 AND t.user_id=$2 AND t.factor_id=$3 AND t.state=2 AND t.confirmed_at IS NOT NULL AND a.active_factors=1`, string(before.TenantID), string(before.UserID), string(factor)).Scan(&snapshot[0], &snapshot[1], &snapshot[2], &snapshot[3])
		if err != nil {
			t.Fatal("original confirmed password TOTP factor snapshot unavailable")
		}
		return snapshot
	}
	factorBefore := factorSnapshot()
	if factorBefore[0] != strconv.FormatUint(mfaBefore.EnrollmentVersion, 10) || factorBefore[1] != strconv.FormatUint(mfaBefore.FactorAuthorityVersion, 10) {
		t.Fatal("completed password TOTP session does not identify its actual enrollment and authority version")
	}
	initial, version := read(original)
	if !initial.Authenticated || initial.Session.ID != sessionID || initial.Principal.UserID != before.UserID || version != before.Version || initial.NeedsRefresh ||
		initial.RefreshEligibleAt == nil || remember.RefreshAfter < time.Minute || !initial.RefreshEligibleAt.Equal(before.LastActivityAt.Add(remember.RefreshAfter)) ||
		(original[0].MaxAge > 0) != f.passwordTOTPPersistent {
		t.Fatal("fresh password TOTP session changed original refresh eligibility or browser persistence")
	}
	if f.passwordTOTPSessionRefresh {
		response, early := refresh(original, proof, version)
		if response.StatusCode != http.StatusConflict || early.Error != "refresh_deferred" || early.CommitOutcome != "none" || early.CommandID != "" {
			t.Fatal("early password TOTP refresh bypassed native eligibility", response.StatusCode, early.Error)
		}
		assertNoDelivery(response, early)
	}

	// The native remember policy has a one-minute floor. Wait for its actual
	// deadline without rewriting stored activity, proof times or policy.
	timer := time.NewTimer(time.Until(*initial.RefreshEligibleAt) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("actual password TOTP refresh eligibility exceeded the journey budget")
	}
	eligible, currentVersion := read(original)
	if !eligible.Authenticated || !eligible.NeedsRefresh || currentVersion != version || !reflect.DeepEqual(native(original[0]), originalRecord) || factorSnapshot() != factorBefore {
		t.Fatal("ordinary reads changed password TOTP authority or failed to expose actual refresh eligibility")
	}
	response, refreshed := refresh(original, proof, version)
	if !f.passwordTOTPSessionRefresh {
		if response.StatusCode != http.StatusServiceUnavailable || refreshed.Error != "unavailable" || refreshed.CommitOutcome == "committed" ||
			!reflect.DeepEqual(native(original[0]), originalRecord) || factorSnapshot() != factorBefore {
			t.Fatal("unselected password TOTP refresh changed genuine authority", response.StatusCode, refreshed.Error)
		}
		// A refusal after native rotation begins can carry an opaque command ID
		// for outcome recovery. It must not carry a replacement credential.
		if refreshed.CommandID != "" {
			if _, err := identity.ParseCommandID(string(refreshed.CommandID)); err != nil {
				t.Fatal("unselected password TOTP refresh returned invalid command metadata")
			}
		}
		assertNoDelivery(response, refreshed)
		proveRegistrationSessionLogout(t, ctx, client, base, origin, original, proof, sessionID, f, features)
		return
	}
	if response.StatusCode != http.StatusOK || refreshed.Error != "" || refreshed.CommitOutcome != "committed" || refreshed.CommandID == "" ||
		refreshed.Version != version+1 || len(response.Cookies()) != 2 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("eligible password TOTP refresh did not commit exactly one successor", response.StatusCode, refreshed.Error, refreshed.CommitOutcome)
	}
	sessionScope, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	csrfScope, err := c.HTTPSession.Refresh.CSRFCookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	var cookie, csrf *http.Cookie
	for _, current := range response.Cookies() {
		var expected http.Cookie
		switch current.Name {
		case sessionScope.Name:
			cookie, expected = current, sessionScope
		case csrfScope.Name:
			csrf, expected = current, csrfScope
		default:
			t.Fatal("password TOTP refresh issued an unrelated cookie")
		}
		if !current.Secure || current.Domain != "" || current.Path != "/" || current.Partitioned || current.HttpOnly != expected.HttpOnly || current.SameSite != expected.SameSite {
			t.Fatal("password TOTP refresh weakened the configured host-cookie scope")
		}
		if f.passwordTOTPPersistent {
			if current.MaxAge <= 0 || current.MaxAge > original[0].MaxAge || current.Expires.IsZero() || current.Expires.After(life.AbsoluteExpiresAt) {
				t.Fatal("password TOTP refresh renewed original persistent lifetime")
			}
		} else if current.MaxAge != 0 || !current.Expires.IsZero() {
			t.Fatal("password TOTP refresh changed browser custody into persistent custody")
		}
	}
	if cookie == nil || csrf == nil || cookie.Value == original[0].Value || csrf.Value == "" || csrf.Value == proof {
		t.Fatal("password TOTP refresh did not replace both original browser credentials")
	}
	nextRecord := native(cookie)
	after, err := nextRecord.Bindings()
	mfaAfter, mfaErr := nextRecord.MFAAuthentication().Bindings()
	csrfAfter, csrfErr := nextRecord.CSRFState().Bindings()
	authorityAfter, authorityErr := after.Authority.Bindings()
	afterLife, lifeErr := nextRecord.Lifetime(after.LastActivityAt)
	wantAuthority := authorityBefore
	wantAuthority.Session.Version++
	if err != nil || mfaErr != nil || csrfErr != nil || authorityErr != nil || lifeErr != nil || mfaAfter != mfaBefore || after.Authentication != before.Authentication ||
		after.Remember != before.Remember || authorityAfter != wantAuthority || factorSnapshot() != factorBefore ||
		after.SessionID != before.SessionID || after.FamilyID != before.FamilyID || after.FamilyVersion != before.FamilyVersion ||
		after.TenantID != before.TenantID || after.UserID != before.UserID || after.Audience != before.Audience || after.Version != before.Version+1 ||
		!after.IssuedAt.Equal(before.IssuedAt) || !after.LastActivityAt.After(before.LastActivityAt) || !afterLife.AbsoluteExpiresAt.Equal(life.AbsoluteExpiresAt) {
		t.Fatal("password TOTP successor substituted original authentication time, assurance, enrolled factor, authority or lifetime")
	}
	nextProof, err := session.ParseCSRFToken(csrf.Value)
	if err != nil || nextRecord.CSRFState().Check(session.CSRFBinding{TenantID: after.TenantID, SessionID: after.SessionID, SessionVersion: after.Version}, nextProof, c.HTTPSession.Refresh.CSRFKey) != nil ||
		csrfAfter.KeyVersion != csrfBefore.KeyVersion || csrfAfter.Digest == csrfBefore.Digest {
		t.Fatal("password TOTP successor lost its new exact-version synchronizer")
	}
	if retired, _ := read(original); retired.Authenticated {
		t.Fatal("retired password TOTP cookie still authenticated")
	}
	replacement := []*http.Cookie{cookie, csrf}
	current, nextVersion := read(replacement)
	if !current.Authenticated || nextVersion != after.Version || current.NeedsRefresh || current.Session.ID != sessionID || !reflect.DeepEqual(current.Principal, initial.Principal) ||
		!current.Session.IssuedAt.Equal(initial.Session.IssuedAt) || !current.Session.AbsoluteExpiresAt.Equal(initial.Session.AbsoluteExpiresAt) {
		t.Fatal("password TOTP successor was not readable with its original owner and lifetime")
	}
	response, denied := refresh(original, proof, version)
	if response.StatusCode != http.StatusUnauthorized || denied.Error != "unauthenticated" || denied.CommitOutcome != "none" || denied.CommandID != "" {
		t.Fatal("replayed original password TOTP cookie retained rotation authority", response.StatusCode)
	}
	assertNoDelivery(response, denied)
	response, denied = refresh(replacement, proof, after.Version)
	if response.StatusCode != http.StatusForbidden || denied.Error != "origin_or_csrf_denied" || denied.CommitOutcome != "none" || denied.CommandID != "" {
		t.Fatal("original password TOTP synchronizer retained successor authority", response.StatusCode)
	}
	assertNoDelivery(response, denied)
	if !reflect.DeepEqual(native(cookie), nextRecord) || factorSnapshot() != factorBefore {
		t.Fatal("rejected password TOTP replays changed the single committed successor or original factor")
	}
	proveRegistrationSessionLogout(t, ctx, client, base, origin, replacement, csrf.Value, sessionID, f, features)
}
