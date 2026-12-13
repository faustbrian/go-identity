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

func TestReferencePostgresOrganizationPasskeyReadHTTPS(t *testing.T) {
	witness := &organizationPasskeyReadHTTPProof{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, passkey: true, passkeySessionHTTP: true,
		organizationPasskeyReadHTTP: witness,
	}, true)
	witness.mu.Lock()
	defer witness.mu.Unlock()
	if !witness.called || !witness.get || !witness.list || !witness.checkedAfterLogout {
		t.Fatal("organization HTTPS reads did not consume the genuine passkey cookie before and after native logout")
	}
	if witness.degraded {
		t.Fatal("organization passkey HTTPS witness unexpectedly used degraded safe admission")
	}
}

type organizationPasskeyReadHTTPProof struct {
	mu                           sync.Mutex
	base                         authorization.Service
	actor                        identity.UserID
	org                          organization.ID
	organizationVersion          uint64
	organizationCalls            int
	called, get, list            bool
	checkedAfterLogout, degraded bool
}

func (w *organizationPasskeyReadHTTPProof) authorize(base authorization.Service) authorization.Service {
	w.base = base
	return w
}

func (w *organizationPasskeyReadHTTPProof) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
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

func (w *organizationPasskeyReadHTTPProof) selection() reference.OrganizationCookieReadConfiguration {
	return reference.OrganizationCookieReadConfiguration{
		Profile: reference.OrganizationReadPasskey,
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
		Get: true, MemberList: true, SafeNamespace: "reference-organization-passkey-read",
		EmergencyMaximumKeys: 64,
		Degraded: func(ctx context.Context, _ identityhttp.SafeRateEvent) error {
			w.mu.Lock()
			w.degraded = true
			w.mu.Unlock()
			return ctx.Err()
		},
	}
}

func (w *organizationPasskeyReadHTTPProof) prove(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base string, credential session.Credential, wire string, actor identity.UserID) func() {
	t.Helper()
	if f.config.Session == nil || f.config.Passkey == nil || f.config.Passkey.TOTP != nil ||
		!strings.HasPrefix(base, "https://") || client == nil || credential.Kind() != session.CredentialCookie {
		t.Fatal("organization HTTPS consumer requires the genuine passkey-only cookie profile")
	}
	cookie, err := f.config.Session.Native.Cookie.DeletionAttributes()
	if err != nil || !cookie.Secure || !cookie.HttpOnly || cookie.Name == "" {
		t.Fatal("organization HTTPS consumer requires the original secure native cookie attributes")
	}
	cookie.Value = wire
	token, err := session.ParseToken(wire)
	if err != nil {
		t.Fatal("original passkey wire token is invalid")
	}
	fromCookie, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal("original passkey cookie credential is invalid")
	}
	keys := f.config.Session.Native.Validation.LookupKeys
	if len(keys) == 0 {
		t.Fatal("original native session lookup key missing")
	}
	originalDigest, err := credential.Digest(keys[0], otpTenant)
	if err != nil {
		t.Fatal("original native passkey credential cannot be resolved")
	}
	cookieDigest, err := fromCookie.Digest(keys[0], otpTenant)
	if err != nil || originalDigest != cookieDigest {
		t.Fatal("organization HTTPS fixture did not retain the exact genuine passkey credential")
	}
	if len(f.config.HTTPSession.TrustedOrigins) == 0 {
		t.Fatal("original passkey HTTPS authority missing")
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
	// synthetic; authentication and logout remain with the native passkey graph.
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
		t.Fatal("original genuine passkey session is absent from native storage")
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
			r.AddCookie(&cookie)
		case "bearer":
			r.Header.Set("Authorization", "Bearer "+wire)
		case "none":
		default:
			t.Fatal("unknown witness transport")
		}
		response, err := browser.Do(r)
		if err != nil {
			t.Fatal("genuine organization passkey HTTPS request failed")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 1<<20 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			response.StatusCode != want || response.Header.Get("Set-Cookie") != "" || response.Header.Get("X-CSRF-Token") != "" || bytes.Contains(body, []byte(wire)) {
			t.Fatal("organization passkey HTTPS status, lifetime, or response custody failed", method, path, response.StatusCode, want)
		}
		for _, values := range response.Header {
			for _, value := range values {
				if strings.Contains(value, wire) {
					t.Fatal("organization passkey HTTPS echoed the original credential in a response header")
				}
			}
		}
		var out organizationhttp.ReadResponse
		if want == http.StatusNotFound {
			return out
		}
		if response.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(body, &out) != nil {
			t.Fatal("organization passkey response is not a closed no-store projection")
		}
		if want != http.StatusOK && (out.Organization.ID != "" || out.Membership.UserID != "" || out.Members != nil || out.NextCursor != "") {
			t.Fatal("denied organization passkey read disclosed organization or membership state")
		}
		return out
	}
	getPath := "/v1/organization/get?organizationID=" + url.QueryEscape(string(org))
	memberPath := "/v1/organization/member/list?organizationID=" + url.QueryEscape(string(org)) + "&limit=1"
	assertGet := func(version uint64) organizationhttp.ReadResponse {
		t.Helper()
		out := call(http.MethodGet, getPath, "cookie", http.StatusOK)
		if out.Organization.ID != org || out.Organization.Version != version || out.Organization.Name != "Completed MFA read fixture" ||
			out.Membership.UserID != actor || out.Membership.Role != organization.RoleMember || out.Membership.Version != version || out.Members != nil || out.NextCursor != "" {
			t.Fatal("genuine passkey cookie did not receive its exact safe current projection")
		}
		return out
	}
	current := assertGet(1)
	users := []string{string(actor), string(owner)}
	sort.Strings(users)
	expectedMember := func(user string) organizationhttp.MemberView {
		role := organization.RoleMember
		if identity.UserID(user) == owner {
			role = organization.RoleOwner
		}
		return organizationhttp.MemberView{UserID: identity.UserID(user), Role: role, Version: 1}
	}
	first := call(http.MethodGet, memberPath, "cookie", http.StatusOK)
	if first.Organization != current.Organization || first.Membership != current.Membership || first.Members == nil || len(*first.Members) != 1 ||
		(*first.Members)[0] != expectedMember(users[0]) || first.NextCursor != (*first.Members)[0].UserID {
		t.Fatal("HTTP first member page lost exact actor, bounds or cursor")
	}
	last := call(http.MethodGet, memberPath+"&cursor="+url.QueryEscape(string(first.NextCursor)), "cookie", http.StatusOK)
	if last.Organization != first.Organization || last.Membership != first.Membership || last.Members == nil || len(*last.Members) != 1 ||
		(*last.Members)[0] != expectedMember(users[1]) || last.NextCursor != "" {
		t.Fatal("HTTP exclusive member cursor did not return the remaining member")
	}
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
		t.Fatal("withdraw exact synthetic current membership", err)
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
		t.Fatal("removed membership reached organization policy instead of failing at native authority")
	}
	restored, err := f.pool.Raw().Exec(ctx, `WITH restored AS (
UPDATE organization.memberships SET state='active',version=version+1,authorization_version=authorization_version+1
WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='removed' RETURNING tenant_id,organization_id
) UPDATE organization.organizations o SET member_count=member_count+1,version=version+1
FROM restored r WHERE o.tenant_id=r.tenant_id AND o.organization_id=r.organization_id`, otpTenant, string(org), string(actor))
	if err != nil || restored.RowsAffected() != 1 {
		t.Fatal("restore exact synthetic current membership", err)
	}
	w.mu.Lock()
	w.organizationVersion = 3
	w.mu.Unlock()
	assertGet(3)
	if sessionState() != beforeSessions {
		t.Fatal("read-only organization passkey HTTPS created, renewed or changed native sessions")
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
			t.Fatal("logged-out passkey cookie reached organization policy instead of failing at native authority")
		}
	}
}
