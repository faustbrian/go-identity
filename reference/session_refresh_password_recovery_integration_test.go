//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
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
	"github.com/jackc/pgx/v5"
)

type referencePasswordRecoveryRefreshWitness struct{ staleFactor, completed bool }

func TestReferencePostgresPasswordRecoverySessionRefreshHTTPS(t *testing.T) {
	for _, stale := range []bool{false, true} {
		name := "selected"
		if stale {
			name = "current-factor-generation-denied"
		}
		t.Run(name, func(t *testing.T) {
			witness := &referencePasswordRecoveryRefreshWitness{staleFactor: stale}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, mfaEnrollment: true, passwordRecovery: true,
				passwordRecoveryRefresh: witness,
				sessionRefreshComposer:  reference.ComposeStoresWithPasswordRecoverySessionRefresh,
			}, true)
			if !witness.completed {
				t.Fatal("existing HTTPS refresh route did not consume genuine recovery completion")
			}
		})
	}
}

func (w *referencePasswordRecoveryRefreshWitness) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, client *http.Client, base, origin string, original session.GetResult, cookies []*http.Cookie, proof string) {
	t.Helper()
	c := f.config
	before, err := original.Session.Bindings()
	factor, factorErr := original.Session.MFAAuthentication().Bindings()
	remember, rememberErr := before.Remember.Bindings()
	beforeAuthority, authorityErr := before.Authority.Bindings()
	lifetime, lifeErr := original.Session.Lifetime(before.LastActivityAt)
	reader, readerErr := features.Sessions()
	if err != nil || factorErr != nil || rememberErr != nil || authorityErr != nil || lifeErr != nil || readerErr != nil || !original.Authenticated || factor.Method != "recovery-code" || factor.RecoverySetID == "" || len(cookies) != 1 || proof == "" || c.HTTPSession == nil || c.HTTPSession.Refresh == nil {
		t.Fatal("HTTPS refresh requires original completed recovery custody")
	}
	schema := pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize()
	protected := func() string {
		t.Helper()
		var snapshot string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY session_id),'[]') FROM `+schema+`.sessions s WHERE session_id<>$1),
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY family_id),'[]') FROM `+schema+`.families s),
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY factor_id),'[]') FROM identity_mfa.totp_factors s),
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY user_id),'[]') FROM identity_mfa.factor_authorities s),
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY set_id),'[]') FROM identity_mfa.recovery_sets s),
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY set_id,code_index),'[]') FROM identity_mfa.recovery_codes s)
)::text`, before.SessionID).Scan(&snapshot); err != nil {
			t.Fatal("read protected recovery state", err)
		}
		return snapshot
	}
	call := func(method, path, csrf string, selected []*http.Cookie, payload []byte, result any) *http.Response {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range selected {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("recovery browser HTTPS request", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || readErr != nil || closeErr != nil || len(body) > 16384 || response.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(body, result) != nil {
			t.Fatal("recovery refresh lost verified HTTPS, bounded redacted JSON or response cleanup")
		}
		for _, group := range [][]*http.Cookie{selected, response.Cookies()} {
			for _, cookie := range group {
				if cookie.Value != "" && bytes.Contains(body, []byte(cookie.Value)) {
					t.Fatal("recovery refresh JSON disclosed cookie custody")
				}
			}
		}
		if csrf != "" && bytes.Contains(body, []byte(csrf)) {
			t.Fatal("recovery refresh JSON disclosed synchronizer custody")
		}
		return response
	}
	refresh := func(selected []*http.Cookie, csrf string, version uint64) (*http.Response, sessionhttp.RefreshResponse) {
		t.Helper()
		body, err := json.Marshal(map[string]uint64{"expectedVersion": version})
		if err != nil {
			t.Fatal(err)
		}
		var result sessionhttp.RefreshResponse
		return call(http.MethodPost, "/v1/session/refresh", csrf, selected, body, &result), result
	}
	noDelivery := func(response *http.Response, result sessionhttp.RefreshResponse) {
		t.Helper()
		if result.Version != 0 || result.CommitOutcome == "committed" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("denied recovery refresh disclosed successor authority")
		}
	}
	native := func(cookie *http.Cookie) session.GetResult {
		t.Helper()
		token, err := session.ParseToken(cookie.Value)
		if err != nil {
			t.Fatal(err)
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		result, err := reader.Get(ctx, session.GetRequest{TenantID: before.TenantID, Credential: credential})
		if err != nil {
			t.Fatal("read genuine recovery browser", err)
		}
		return result
	}
	kept := protected()
	response, early := refresh(cookies, proof, before.Version)
	if response.StatusCode != http.StatusConflict || early.Error != "refresh_deferred" || early.CommitOutcome != "none" || early.CommandID != "" || protected() != kept {
		t.Fatal("recovery browser bypassed original refresh eligibility")
	}
	noDelivery(response, early)
	if w.staleFactor {
		// Controlled authoritative revocation fixture only: advance, never
		// restore or weaken, the genuine factor's generation. This does not
		// claim execution of the separate factor-management lifecycle API.
		tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::numeric`, before.TenantID, before.UserID, strconv.FormatUint(factor.FactorAuthorityVersion, 10))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("advance genuine current factor-generation fixture", err)
		}
		kept = protected()
		response, denied := refresh(cookies, proof, before.Version)
		if response.StatusCode != http.StatusUnauthorized || denied.Error != "unauthenticated" || native(cookies[0]).Authenticated || protected() != kept {
			t.Fatal("stale factor generation refreshed original recovery session", response.StatusCode, denied.Error)
		}
		noDelivery(response, denied)
		w.completed = true
		return
	}
	// Retain the original refresh interval and actual recovery consumption.
	timer := time.NewTimer(max(0, time.Until(before.LastActivityAt.Add(remember.RefreshAfter))) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("original recovery refresh interval exceeded journey budget")
	}
	response, refreshed := refresh(cookies, proof, before.Version)
	if response.StatusCode != http.StatusOK || refreshed.Error != "" || refreshed.CommitOutcome != "committed" || refreshed.CommandID == "" || refreshed.Version != before.Version+1 || len(response.Cookies()) != 2 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("selected recovery HTTPS refresh did not commit one successor", response.StatusCode, refreshed.Error, refreshed.CommitOutcome)
	}
	sessionScope, _ := c.Session.Native.Cookie.DeletionAttributes()
	csrfScope, _ := c.HTTPSession.Refresh.CSRFCookie.DeletionAttributes()
	var nextCookie, nextCSRF *http.Cookie
	for _, cookie := range response.Cookies() {
		var expected http.Cookie
		switch cookie.Name {
		case sessionScope.Name:
			nextCookie, expected = cookie, sessionScope
		case csrfScope.Name:
			nextCSRF, expected = cookie, csrfScope
		default:
			t.Fatal("recovery refresh delivered an unrelated cookie")
		}
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.HttpOnly != expected.HttpOnly || cookie.SameSite != expected.SameSite || cookie.Partitioned || cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
			t.Fatal("recovery refresh changed original browser-session cookie policy")
		}
	}
	if nextCookie == nil || nextCSRF == nil || nextCookie.Value == cookies[0].Value || nextCSRF.Value == proof {
		t.Fatal("recovery refresh lost new version-bound browser custody")
	}
	nextCookies := []*http.Cookie{nextCookie, nextCSRF}
	successor := native(nextCookie)
	after, err := successor.Session.Bindings()
	afterFactor, factorErr := successor.Session.MFAAuthentication().Bindings()
	afterAuthority, authorityErr := after.Authority.Bindings()
	afterLife, lifeErr := successor.Session.Lifetime(after.LastActivityAt)
	wantAuthority := beforeAuthority
	wantAuthority.Session.Version++
	if err != nil || factorErr != nil || authorityErr != nil || lifeErr != nil || !successor.Authenticated || afterFactor != factor || after.Authentication != before.Authentication || after.Remember != before.Remember || afterAuthority != wantAuthority || after.SessionID != before.SessionID || after.FamilyID != before.FamilyID || after.FamilyVersion != before.FamilyVersion || after.Version != before.Version+1 || !after.IssuedAt.Equal(before.IssuedAt) || !afterLife.AbsoluteExpiresAt.Equal(lifetime.AbsoluteExpiresAt) || native(cookies[0]).Authenticated || protected() != kept {
		t.Fatal("recovery HTTPS refresh changed historical proof, lifetime, factor or sibling authority")
	}
	commandBytes, _ := base64.RawURLEncoding.Strict().DecodeString(string(refreshed.CommandID))
	effects := func() [4]int {
		t.Helper()
		var counts [4]int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM `+schema+`.session_rotations WHERE command_id=$1),
 (SELECT count(*) FROM `+schema+`.retired_tokens WHERE command_id=$1),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, commandBytes).Scan(&counts[0], &counts[1], &counts[2], &counts[3]); err != nil {
			t.Fatal("read recovery HTTPS refresh same-command effects", err)
		}
		return counts
	}
	if effects() != ([4]int{1, 1, 1, 1}) {
		t.Fatal("recovery HTTPS refresh lost native/audit/lifecycle atomicity")
	}
	response, oldCSRF := refresh(nextCookies, proof, after.Version)
	if response.StatusCode != http.StatusForbidden || protected() != kept || effects() != ([4]int{1, 1, 1, 1}) || !reflect.DeepEqual(native(nextCookie).Session, successor.Session) {
		t.Fatal("old recovery synchronizer authorized the successor")
	}
	noDelivery(response, oldCSRF)
	proveRegistrationSessionLogout(t, ctx, client, base, origin, nextCookies, nextCSRF.Value, before.SessionID, f, features)
	kept = protected()
	response, revoked := refresh(nextCookies, nextCSRF.Value, after.Version)
	if response.StatusCode != http.StatusUnauthorized || revoked.Error != "unauthenticated" || protected() != kept || effects() != ([4]int{1, 1, 1, 1}) {
		t.Fatal("revoked recovery browser refreshed or duplicated original effects", response.StatusCode, revoked.Error)
	}
	noDelivery(response, revoked)
	w.completed = true
}
