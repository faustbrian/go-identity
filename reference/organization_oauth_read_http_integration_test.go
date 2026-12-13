//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresOrganizationOAuthReadHTTPS(t *testing.T) {
	witness := &organizationOAuthReadHTTPProof{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, socialOIDC: true, socialOIDCHTTPSignin: true,
		organizationOAuthReadHTTP: witness,
	}, true)
	witness.mu.Lock()
	defer witness.mu.Unlock()
	if !witness.called || !witness.get || !witness.list || !witness.checkedAfterLogout {
		t.Fatal("organization HTTPS reads did not consume the genuine linked social OAuth cookie before and after strict logout")
	}
	if witness.degraded {
		t.Fatal("organization OAuth HTTPS witness unexpectedly used degraded safe admission")
	}
}

type organizationOAuthReadHTTPProof struct {
	mu                           sync.Mutex
	base                         authorization.Service
	actor                        identity.UserID
	org                          organization.ID
	organizationVersion          uint64
	organizationCalls            int
	called, get, list            bool
	checkedAfterLogout, degraded bool
}

func (w *organizationOAuthReadHTTPProof) authorize(base authorization.Service) authorization.Service {
	w.base = base
	return w
}

func (w *organizationOAuthReadHTTPProof) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if !strings.HasPrefix(string(c.Request.Action), "identity.organization.") {
		return w.base.Decide(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.organizationCalls++
	op := organization.Operation(c.Request.Action)
	version, _ := c.Request.Resource.Attributes["organization.policy-version"].String()
	allowed := w.called && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectUser &&
		c.Request.Subject.ID == authorization.SubjectID(w.actor) && c.Request.Tenant == authorization.TenantID(otpTenant) &&
		c.Request.Resource.Type == "organization" && c.Request.Resource.ID == authorization.ResourceID(w.org) &&
		version == strconv.FormatUint(w.organizationVersion, 10) && c.CorrelationID == string(op) &&
		(op == organization.Get || op == organization.ListMembers)
	if !allowed {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	w.get = w.get || op == organization.Get
	w.list = w.list || op == organization.ListMembers
	return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
}

func (w *organizationOAuthReadHTTPProof) selection() reference.OrganizationCookieReadConfiguration {
	return reference.OrganizationCookieReadConfiguration{
		Profile: reference.OrganizationReadSocialOAuth,
		Core: organization.Config{
			MaximumDuration: 4 * time.Second, PolicyID: "organization", PolicyVersion: 9,
			MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000,
			ValidateCanonicalID: func(ctx context.Context, id organization.ID) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				_, err := identity.ParseSubjectID(string(id))
				return err
			},
		},
		Get: true, MemberList: true, SafeNamespace: "reference-organization-oauth-read",
		EmergencyMaximumKeys: 64,
		Degraded: func(ctx context.Context, _ identityhttp.SafeRateEvent) error {
			w.mu.Lock()
			w.degraded = true
			w.mu.Unlock()
			return ctx.Err()
		},
	}
}

func (w *organizationOAuthReadHTTPProof) prove(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base string, cookie *http.Cookie, actor identity.UserID) func() {
	t.Helper()
	if f.config.Session == nil || f.config.SocialOAuth == nil || f.config.SocialOAuth.Signin == nil ||
		f.config.HTTPSession == nil || len(f.config.HTTPSession.TrustedOrigins) == 0 ||
		!strings.HasPrefix(base, "https://") || client == nil || cookie == nil || cookie.Value == "" || actor == "" {
		t.Fatal("organization HTTPS consumer requires the genuine linked social OAuth cookie profile")
	}
	wantCookie, err := f.config.Session.Native.Cookie.DeletionAttributes()
	if err != nil || cookie.Name != wantCookie.Name || !cookie.Secure || !cookie.HttpOnly ||
		cookie.Path != wantCookie.Path || cookie.Domain != wantCookie.Domain || cookie.SameSite != wantCookie.SameSite {
		t.Fatal("organization HTTPS consumer requires the original secure native OAuth cookie attributes")
	}
	if _, err := session.ParseToken(cookie.Value); err != nil {
		t.Fatal("original HTTPS-issued OAuth cookie token is invalid")
	}
	orgID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	ownerID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	org, owner := organization.ID(orgID), identity.UserID(ownerID)
	// Only organization/member rows and the unrelated owner's foreign key are
	// synthetic; authentication and logout remain with the native OAuth graph.
	seedOrganizationMFAReadFixture(t, ctx, f, org, actor, owner)
	w.mu.Lock()
	w.actor, w.org, w.organizationVersion, w.called = actor, org, 1, true
	w.mu.Unlock()

	sessionState := func() string {
		t.Helper()
		table := pgx.Identifier{f.config.Session.Native.Execution.Repository.Schema, "sessions"}.Sanitize()
		var state string
		err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(jsonb_build_array(session_id,version::text,family_version::text,state,expires_at,record->'IssuedAt',record->'LastActivityAt',record->'Remember') ORDER BY session_id)::text,'[]') FROM `+table+` WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(actor)).Scan(&state)
		if err != nil {
			t.Fatal("read independent native session cardinality and lifetime state", err)
		}
		return state
	}
	beforeSessions := sessionState()
	if beforeSessions == "[]" {
		t.Fatal("original genuine OAuth session is absent from native storage")
	}
	browser := *client
	browser.Jar = nil
	call := func(method, path, transport string, want int) organizationhttp.ReadResponse {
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
			t.Fatal("genuine organization OAuth HTTPS request failed")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 1<<20 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			response.StatusCode != want || response.Header.Get("Set-Cookie") != "" || response.Header.Get("X-CSRF-Token") != "" || bytes.Contains(body, []byte(cookie.Value)) {
			t.Fatal("organization OAuth HTTPS status, lifetime, or response custody failed", method, path, response.StatusCode, want)
		}
		for _, values := range response.Header {
			for _, value := range values {
				if strings.Contains(value, cookie.Value) {
					t.Fatal("organization OAuth HTTPS echoed the original credential in a response header")
				}
			}
		}
		var out organizationhttp.ReadResponse
		if want == http.StatusNotFound {
			return out
		}
		if response.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(body, &out) != nil {
			t.Fatal("organization OAuth response is not a closed no-store projection")
		}
		if want != http.StatusOK && (out.Organization.ID != "" || out.Membership.UserID != "" || out.Members != nil || out.NextCursor != "") {
			t.Fatal("denied organization OAuth read disclosed organization or membership state")
		}
		return out
	}
	getPath := "/v1/organization/get?organizationID=" + url.QueryEscape(string(org))
	memberPath := "/v1/organization/member/list?organizationID=" + url.QueryEscape(string(org)) + "&limit=1"
	users := []string{string(actor), string(owner)}
	sort.Strings(users)
	assertCurrent := func(version uint64) {
		t.Helper()
		current := call(http.MethodGet, getPath, "cookie", http.StatusOK)
		if current.Organization.ID != org || current.Organization.Version != version || current.Organization.Name != "Completed MFA read fixture" ||
			current.Membership.UserID != actor || current.Membership.Role != organization.RoleMember || current.Membership.Version != version || current.Members != nil || current.NextCursor != "" {
			t.Fatal("genuine OAuth cookie did not receive its exact safe current projection")
		}
		cursor := identity.UserID("")
		for index, user := range users {
			path := memberPath
			if cursor != "" {
				path += "&cursor=" + url.QueryEscape(string(cursor))
			}
			page := call(http.MethodGet, path, "cookie", http.StatusOK)
			role, memberVersion := organization.RoleMember, version
			if identity.UserID(user) == owner {
				role, memberVersion = organization.RoleOwner, 1
			}
			expected := organizationhttp.MemberView{UserID: identity.UserID(user), Role: role, Version: memberVersion}
			next := identity.UserID("")
			if index == 0 {
				next = identity.UserID(user)
			}
			if page.Organization != current.Organization || page.Membership != current.Membership || page.Members == nil || len(*page.Members) != 1 ||
				(*page.Members)[0] != expected || page.NextCursor != next {
				t.Fatal("bounded OAuth member page lost exact current state or exclusive cursor")
			}
			cursor = page.NextCursor
		}
	}
	assertCurrent(1)
	for _, path := range []string{getPath, memberPath} {
		call(http.MethodGet, path, "bearer", http.StatusBadRequest)
		call(http.MethodGet, path, "none", http.StatusForbidden)
	}
	call(http.MethodGet, "/v1/organization/get?organizationID="+url.QueryEscape(string(ownerID)), "cookie", http.StatusForbidden)
	for _, disabled := range []struct{ method, path string }{
		{http.MethodPost, "/v1/organization/create"},
		{http.MethodPost, "/v1/organization/update"},
		{http.MethodPost, "/v1/organization/member/add"},
		{http.MethodGet, "/v1/organization/list?limit=1"},
		{http.MethodGet, "/v1/organization/active-get"},
	} {
		call(disabled.method, disabled.path, "cookie", http.StatusNotFound)
	}
	removed, err := f.pool.Raw().Exec(ctx, `WITH removed AS (
UPDATE organization.memberships SET state='removed',version=version+1,authorization_version=authorization_version+1
WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active' RETURNING tenant_id,organization_id
) UPDATE organization.organizations o SET member_count=member_count-1,version=version+1
FROM removed r WHERE o.tenant_id=r.tenant_id AND o.organization_id=r.organization_id`, otpTenant, string(org), string(actor))
	if err != nil || removed.RowsAffected() != 1 {
		t.Fatal("withdraw exact synthetic current OAuth membership", err)
	}
	w.mu.Lock()
	w.organizationVersion = 2
	beforeDeniedCalls := w.organizationCalls
	w.mu.Unlock()
	for _, path := range []string{getPath, memberPath} {
		call(http.MethodGet, path, "cookie", http.StatusForbidden)
	}
	w.mu.Lock()
	removedReachedPolicy := w.organizationCalls != beforeDeniedCalls
	w.mu.Unlock()
	if removedReachedPolicy {
		t.Fatal("removed OAuth membership reached organization policy instead of failing at native authority")
	}
	restored, err := f.pool.Raw().Exec(ctx, `WITH restored AS (
UPDATE organization.memberships SET state='active',version=version+1,authorization_version=authorization_version+1
WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='removed' RETURNING tenant_id,organization_id
) UPDATE organization.organizations o SET member_count=member_count+1,version=version+1
FROM restored r WHERE o.tenant_id=r.tenant_id AND o.organization_id=r.organization_id`, otpTenant, string(org), string(actor))
	if err != nil || restored.RowsAffected() != 1 {
		t.Fatal("restore exact synthetic current OAuth membership", err)
	}
	w.mu.Lock()
	w.organizationVersion = 3
	w.mu.Unlock()
	assertCurrent(3)
	if sessionState() != beforeSessions {
		t.Fatal("read-only organization OAuth HTTPS created, renewed or changed native sessions")
	}
	return func() {
		w.mu.Lock()
		beforeLogoutCalls := w.organizationCalls
		w.mu.Unlock()
		for _, path := range []string{getPath, memberPath} {
			call(http.MethodGet, path, "cookie", http.StatusForbidden)
		}
		w.mu.Lock()
		logoutReachedPolicy := w.organizationCalls != beforeLogoutCalls
		w.checkedAfterLogout = true
		w.mu.Unlock()
		if logoutReachedPolicy {
			t.Fatal("logged-out OAuth cookie reached organization policy instead of failing at native authority")
		}
	}
}
