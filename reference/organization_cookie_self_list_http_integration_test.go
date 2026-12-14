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
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresOrganizationPasskeySelfListHTTPS(t *testing.T) {
	witness := &organizationPasskeySelfListHTTPProof{newOrganizationCookieSelfListHTTPProof(reference.OrganizationReadPasskey)}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, passkey: true, passkeySessionHTTP: true,
		organizationPasskeyReadHTTP: witness,
	}, true)
	witness.assertCompleted(t)
}

func TestReferencePostgresOrganizationOAuthSelfListHTTPS(t *testing.T) {
	witness := &organizationOAuthSelfListHTTPProof{newOrganizationCookieSelfListHTTPProof(reference.OrganizationReadSocialOAuth)}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, socialOIDC: true, socialOIDCHTTPSignin: true,
		organizationOAuthReadHTTP: witness,
	}, true)
	witness.assertCompleted(t)
}

// Reuse the existing self-list policy/row fixtures, but retain each actual
// Reference login graph and exact profile-specific cookie witness signature.
type organizationCookieSelfListHTTPProof struct {
	*organizationMFASelfListHTTPProof
	profile            reference.OrganizationCookieReadProfile
	checkedAfterLogout bool
}

func newOrganizationCookieSelfListHTTPProof(profile reference.OrganizationCookieReadProfile) *organizationCookieSelfListHTTPProof {
	return &organizationCookieSelfListHTTPProof{organizationMFASelfListHTTPProof: &organizationMFASelfListHTTPProof{}, profile: profile}
}

func (w *organizationCookieSelfListHTTPProof) selection() reference.OrganizationCookieReadConfiguration {
	c := w.organizationMFASelfListHTTPProof.selection()
	return reference.OrganizationCookieReadConfiguration{
		Profile: w.profile, Core: c.Core, ListOrganizations: true,
		SafeNamespace: "reference-organization-cookie-self-list", EmergencyMaximumKeys: c.EmergencyMaximumKeys, Degraded: c.Degraded,
	}
}

func (w *organizationCookieSelfListHTTPProof) assertCompleted(t *testing.T) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.called || !w.checkedAfterLogout || w.degraded {
		t.Fatal("selected self-list did not consume the genuine cookie before and after logout with normal safe admission")
	}
}

type organizationPasskeySelfListHTTPProof struct {
	*organizationCookieSelfListHTTPProof
}

func (w *organizationPasskeySelfListHTTPProof) prove(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base string, credential session.Credential, wire string, actor identity.UserID) func() {
	t.Helper()
	if f.config.Passkey == nil || f.config.Passkey.TOTP != nil || f.config.Session == nil || credential.Kind() != session.CredentialCookie {
		t.Fatal("self-list requires the actual Reference passkey-only cookie graph")
	}
	cookie, err := f.config.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	cookie.Value = wire
	token, err := session.ParseToken(wire)
	if err != nil {
		t.Fatal(err)
	}
	fromCookie, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	keys := f.config.Session.Native.Validation.LookupKeys
	if len(keys) == 0 {
		t.Fatal("native passkey lookup key missing")
	}
	original, err := credential.Digest(keys[0], otpTenant)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := fromCookie.Digest(keys[0], otpTenant)
	if err != nil || original != observed {
		t.Fatal("self-list replaced the genuine passkey cookie credential")
	}
	return w.proveSelfList(t, ctx, f, client, base, &cookie, actor)
}

type organizationOAuthSelfListHTTPProof struct {
	*organizationCookieSelfListHTTPProof
}

func (w *organizationOAuthSelfListHTTPProof) prove(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base string, cookie *http.Cookie, actor identity.UserID) func() {
	t.Helper()
	if f.config.SocialOAuth == nil || f.config.SocialOAuth.Signin == nil {
		t.Fatal("self-list requires the actual Reference social OAuth cookie graph")
	}
	return w.proveSelfList(t, ctx, f, client, base, cookie, actor)
}

func (w *organizationCookieSelfListHTTPProof) proveSelfList(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base string, cookie *http.Cookie, actor identity.UserID) func() {
	t.Helper()
	if f.config.Session == nil || f.config.HTTPSession == nil || len(f.config.HTTPSession.TrustedOrigins) == 0 || !strings.HasPrefix(base, "https://") || client == nil || cookie == nil || cookie.Value == "" || actor == "" {
		t.Fatal("self-list requires the genuine Reference HTTPS cookie graph")
	}
	wantCookie, err := f.config.Session.Native.Cookie.DeletionAttributes()
	if err != nil || cookie.Name != wantCookie.Name || !cookie.Secure || !cookie.HttpOnly || cookie.Path != wantCookie.Path || cookie.Domain != wantCookie.Domain || cookie.SameSite != wantCookie.SameSite {
		t.Fatal("self-list lost original native secure cookie attributes")
	}
	if _, err := session.ParseToken(cookie.Value); err != nil {
		t.Fatal("self-list received an invalid native cookie")
	}
	ids := seedOrganizationMFASelfListFixture(t, ctx, f, actor)
	w.mu.Lock()
	w.actor, w.called = actor, true
	w.versions, w.denied, w.seen = make(map[organization.ID]uint64), map[organization.ID]bool{ids[1]: true}, make(map[organization.ID]int)
	for _, id := range ids {
		w.versions[id] = 1
	}
	w.mu.Unlock()
	native := f.config.Session.Native
	sessionState := func() string {
		t.Helper()
		table := pgx.Identifier{native.Execution.Repository.Schema, "sessions"}.Sanitize()
		var state string
		err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(jsonb_build_array(session_id,version::text,family_version::text,state,expires_at,record->'IssuedAt',record->'LastActivityAt',record->'Remember') ORDER BY session_id)::text,'[]') FROM `+table+` WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(actor)).Scan(&state)
		if err != nil {
			t.Fatal("read original native session cardinality and lifetime", err)
		}
		return state
	}
	beforeSessions := sessionState()
	if beforeSessions == "[]" {
		t.Fatal("genuine native cookie session is absent from storage")
	}
	browser := *client
	browser.Jar = nil
	call := func(method, path, transport string, want int) organizationhttp.OrganizationListResponse {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = strings.TrimPrefix(string(f.config.HTTPSession.TrustedOrigins[0]), "https://")
		switch transport {
		case "cookie":
			r.AddCookie(cookie)
		case "bearer":
			r.Header.Set("Authorization", "Bearer "+cookie.Value)
		case "none":
		default:
			t.Fatal("unknown witness transport")
		}
		response, err := browser.Do(r)
		if err != nil {
			t.Fatal("organization cookie self-list HTTPS request failed", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 1<<20 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.StatusCode != want || response.Header.Get("Set-Cookie") != "" || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("cookie self-list HTTPS status or response custody failed", method, path, response.StatusCode, want)
		}
		for _, values := range response.Header {
			for _, value := range values {
				if strings.Contains(value, cookie.Value) {
					t.Fatal("self-list echoed its original credential in a header")
				}
			}
		}
		for _, private := range []string{cookie.Value, string(actor), otpTenant, "tenantID", "userID", "membership", "authority", "credential", "factor"} {
			if bytes.Contains(body, []byte(private)) {
				t.Fatal("self-list disclosed private authentication or membership state")
			}
		}
		var out organizationhttp.OrganizationListResponse
		if want == http.StatusNotFound {
			return out
		}
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("self-list response lost no-store custody")
		}
		if want != http.StatusOK {
			var failure map[string]string
			if json.Unmarshal(body, &failure) != nil || len(failure) != 1 || failure["error"] == "" {
				t.Fatal("denied self-list disclosed a partial page or cursor")
			}
			return out
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&out) != nil || out.Organizations == nil || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("self-list did not return its closed safe organization projection")
		}
		return out
	}
	const listPath = "/v1/organization/list?limit=1"
	assertPage := func(path string, expected []int) organizationhttp.OrganizationListResponse {
		t.Helper()
		out := call(http.MethodGet, path, "cookie", http.StatusOK)
		want := make([]organizationhttp.OrganizationView, len(expected))
		for i, index := range expected {
			want[i] = organizationhttp.OrganizationView{ID: ids[index], Name: "Completed MFA self-list fixture", Slug: "mfa-self-list-" + strconv.Itoa(index), Version: 1}
		}
		if !reflect.DeepEqual(out.Organizations, want) {
			t.Fatal("self-list changed the exact current visible page or ordering")
		}
		return out
	}
	first := assertPage(listPath, []int{0})
	if first.NextCursor == "" {
		t.Fatal("bounded self-list lost its native continuation")
	}
	continuedPath := listPath + "&cursor=" + url.QueryEscape(string(first.NextCursor))
	if page := assertPage(continuedPath, []int{2}); page.NextCursor != "" {
		t.Fatal("final visible page invented a cursor")
	}
	call(http.MethodGet, listPath, "none", http.StatusForbidden)
	call(http.MethodGet, listPath, "bearer", http.StatusBadRequest)
	for _, query := range []string{"", "limit=01", "limit=201", "limit=1&tenantID=other", "limit=1&userID=" + url.QueryEscape(string(actor)), "limit=1&organizationID=" + url.QueryEscape(string(ids[0]))} {
		call(http.MethodGet, "/v1/organization/list?"+query, "cookie", http.StatusBadRequest)
	}
	for _, disabled := range []struct{ method, path string }{
		{http.MethodGet, "/v1/organization/get?organizationID=" + url.QueryEscape(string(ids[0]))},
		{http.MethodGet, "/v1/organization/member/list?organizationID=" + url.QueryEscape(string(ids[0])) + "&limit=1"},
		{http.MethodGet, "/v1/organization/active-get"},
		{http.MethodPost, "/v1/organization/create"},
	} {
		call(disabled.method, disabled.path, "cookie", http.StatusNotFound)
	}
	w.mu.Lock()
	w.denied[ids[0]], w.denied[ids[2]] = true, true
	w.mu.Unlock()
	if page := assertPage(listPath, nil); page.NextCursor != "" {
		t.Fatal("policy-denied self-list retained a cursor")
	}
	w.mu.Lock()
	delete(w.denied, ids[0])
	delete(w.denied, ids[2])
	w.mu.Unlock()
	removeOrganizationMFASelfListMember(t, ctx, f, ids[0], actor)
	w.mu.Lock()
	w.versions[ids[0]] = 2
	beforeRemoved := w.seen[ids[0]]
	w.mu.Unlock()
	if page := assertPage(listPath, []int{2}); page.NextCursor != "" {
		t.Fatal("removed self-list membership retained a continuation")
	}
	assertPage(continuedPath, []int{2})
	if sessionState() != beforeSessions {
		t.Fatal("read-only self-list created, renewed or changed native sessions")
	}
	w.mu.Lock()
	invalidPolicy := w.seen[ids[0]] != beforeRemoved || w.seen[ids[1]] == 0 || w.seen[ids[2]] == 0 || w.seen[ids[3]] != 0 || w.seen[ids[4]] != 0 || w.degraded
	w.mu.Unlock()
	if invalidPolicy {
		t.Fatal("self-list retained removed authority, bypassed current policy or admitted unrelated organizations")
	}
	return func() {
		w.mu.Lock()
		beforeLogout := len(w.seen)
		calls := 0
		for _, count := range w.seen {
			calls += count
		}
		w.mu.Unlock()
		call(http.MethodGet, listPath, "cookie", http.StatusForbidden)
		call(http.MethodGet, continuedPath, "cookie", http.StatusForbidden)
		w.mu.Lock()
		afterCalls := 0
		for _, count := range w.seen {
			afterCalls += count
		}
		changed := len(w.seen) != beforeLogout || afterCalls != calls
		w.checkedAfterLogout = true
		w.mu.Unlock()
		if changed {
			t.Fatal("logged-out native cookie reached self-list policy")
		}
	}
}
