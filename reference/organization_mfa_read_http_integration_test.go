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

func TestReferencePostgresOrganizationCompletedMFAReadHTTPS(t *testing.T) {
	witness := &organizationMFAReadHTTPProof{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaOTPEnrollment: true, organizationMFAReadHTTP: witness,
	}, true)
	witness.mu.Lock()
	defer witness.mu.Unlock()
	if !witness.called || !witness.get || !witness.list {
		t.Fatal("selected organization HTTPS reads never consumed the completed OTP session")
	}
}

type organizationMFAReadHTTPProof struct {
	mu                sync.Mutex
	base              authorization.Service
	actor             identity.UserID
	org               organization.ID
	called, get, list bool
	deny              bool
	degraded          bool
}

func (w *organizationMFAReadHTTPProof) authorize(base authorization.Service) authorization.Service {
	w.base = base
	return w
}

func (w *organizationMFAReadHTTPProof) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if !strings.HasPrefix(string(c.Request.Action), "identity.organization.") {
		return w.base.Decide(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	op := organization.Operation(c.Request.Action)
	version, _ := c.Request.Resource.Attributes["organization.policy-version"].String()
	allowed := !w.deny && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectUser &&
		c.Request.Subject.ID == authorization.SubjectID(w.actor) && c.Request.Tenant == authorization.TenantID(otpTenant) &&
		c.Request.Resource.Type == "organization" && c.Request.Resource.ID == authorization.ResourceID(w.org) &&
		version == "1" && c.CorrelationID == string(op) && (op == organization.Get || op == organization.ListMembers)
	if !allowed {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	w.get = w.get || op == organization.Get
	w.list = w.list || op == organization.ListMembers
	return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
}

func (w *organizationMFAReadHTTPProof) selection() reference.OrganizationMFAReadConfiguration {
	return reference.OrganizationMFAReadConfiguration{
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
		Get: true, MemberList: true, SafeNamespace: "reference-organization-mfa-read",
		EmergencyMaximumKeys: 64,
		Degraded: func(ctx context.Context, _ identityhttp.SafeRateEvent) error {
			w.mu.Lock()
			w.degraded = true
			w.mu.Unlock()
			return ctx.Err()
		},
	}
}

func (w *organizationMFAReadHTTPProof) prove(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base string, credential session.Credential, actor identity.UserID, cookie *http.Cookie) {
	t.Helper()
	wantCookie, err := f.config.Session.Native.Cookie.DeletionAttributes()
	if err != nil || !strings.HasPrefix(base, "https://") || cookie == nil || cookie.Name != wantCookie.Name ||
		!cookie.Secure || !cookie.HttpOnly || cookie.Path != wantCookie.Path || cookie.Domain != wantCookie.Domain {
		t.Fatal("consumer requires the exact native secure OTP session cookie over HTTPS")
	}
	token, err := session.ParseToken(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	fromCookie, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	keys := f.config.Session.Native.Validation.LookupKeys
	if len(keys) == 0 {
		t.Fatal("original native session lookup key missing")
	}
	originalDigest, err := credential.Digest(keys[0], otpTenant)
	if err != nil {
		t.Fatal(err)
	}
	cookieDigest, err := fromCookie.Digest(keys[0], otpTenant)
	if err != nil || originalDigest != cookieDigest || credential.Kind() != session.CredentialCookie {
		t.Fatal("HTTP fixture did not retain the exact completed OTP credential", err)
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
	seedOrganizationMFAReadFixture(t, ctx, f, org, actor, owner)
	w.mu.Lock()
	w.actor, w.org, w.called = actor, org, true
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
		t.Fatal("original completed OTP session is absent from native storage")
	}
	browser := *client
	browser.Jar = nil
	call := func(t *testing.T, method, path, transport string, want int) organizationhttp.ReadResponse {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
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
			t.Fatal("genuine organization MFA HTTPS request failed", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 1<<20 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			response.StatusCode != want || response.Header.Get("Set-Cookie") != "" || response.Header.Get("X-CSRF-Token") != "" || bytes.Contains(body, []byte(cookie.Value)) {
			t.Fatal("organization MFA HTTPS status, lifetime, or response custody failed", method, path, response.StatusCode, want)
		}
		var out organizationhttp.ReadResponse
		if want == http.StatusNotFound {
			return out
		}
		if response.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(body, &out) != nil {
			t.Fatal("organization MFA read response is not a closed no-store projection")
		}
		if want != http.StatusOK && (out.Organization.ID != "" || out.Membership.UserID != "" || out.Members != nil || out.NextCursor != "") {
			t.Fatal("denied organization MFA read disclosed organization or membership state")
		}
		return out
	}
	getPath := "/v1/organization/get?organizationID=" + url.QueryEscape(string(org))
	memberPath := "/v1/organization/member/list?organizationID=" + url.QueryEscape(string(org)) + "&limit=1"
	assertGet := func(t *testing.T) {
		t.Helper()
		out := call(t, http.MethodGet, getPath, "cookie", http.StatusOK)
		if out.Organization.ID != org || out.Organization.Version != 1 || out.Organization.Name != "Completed MFA read fixture" ||
			out.Membership.UserID != actor || out.Membership.Role != organization.RoleMember || out.Membership.Version != 1 || out.Members != nil || out.NextCursor != "" {
			t.Fatal("genuine completed MFA cookie did not receive its exact safe current projection")
		}
	}
	assertGet(t)
	users := []string{string(actor), string(owner)}
	sort.Strings(users)
	first := call(t, http.MethodGet, memberPath, "cookie", http.StatusOK)
	if first.Organization.ID != org || first.Membership.UserID != actor || first.Members == nil || len(*first.Members) != 1 ||
		string((*first.Members)[0].UserID) != users[0] || first.NextCursor != (*first.Members)[0].UserID {
		t.Fatal("HTTP first member page lost exact actor, bounds or cursor")
	}
	last := call(t, http.MethodGet, memberPath+"&cursor="+url.QueryEscape(string(first.NextCursor)), "cookie", http.StatusOK)
	if last.Organization.ID != org || last.Membership.UserID != actor || last.Members == nil || len(*last.Members) != 1 ||
		string((*last.Members)[0].UserID) != users[1] || last.NextCursor != "" {
		t.Fatal("HTTP exclusive member cursor did not return the remaining member")
	}
	for _, path := range []string{getPath, memberPath} {
		call(t, http.MethodGet, path, "bearer", http.StatusBadRequest)
		call(t, http.MethodGet, path, "none", http.StatusForbidden)
	}
	call(t, http.MethodGet, "/v1/organization/get?organizationID="+url.QueryEscape(string(ownerID)), "cookie", http.StatusForbidden)
	for _, disabled := range []struct{ method, path string }{
		{http.MethodPost, "/v1/organization/create"},
		{http.MethodPost, "/v1/organization/update"},
		{http.MethodPost, "/v1/organization/member/add"},
		{http.MethodGet, "/v1/organization/list?limit=1"},
		{http.MethodGet, "/v1/organization/active-get"},
	} {
		call(t, disabled.method, disabled.path, "cookie", http.StatusNotFound)
	}
	w.mu.Lock()
	w.deny = true
	w.mu.Unlock()
	for _, path := range []string{getPath, memberPath} {
		call(t, http.MethodGet, path, "cookie", http.StatusForbidden)
	}
	w.mu.Lock()
	w.deny = false
	w.mu.Unlock()
	assertGet(t)
	for _, fixture := range []struct{ name, withdraw, restore string }{
		{"removed member", `WITH removed AS (
UPDATE organization.memberships SET state='removed',version=version+1,authorization_version=authorization_version+1 WHERE tenant_id=$1 AND user_id=$2 RETURNING tenant_id,organization_id
) UPDATE organization.organizations o SET member_count=member_count-1,version=version+1 FROM removed r WHERE o.tenant_id=r.tenant_id AND o.organization_id=r.organization_id`, `WITH restored AS (
UPDATE organization.memberships SET state='active',version=version-1,authorization_version=authorization_version-1 WHERE tenant_id=$1 AND user_id=$2 RETURNING tenant_id,organization_id
) UPDATE organization.organizations o SET member_count=member_count+1,version=version-1 FROM restored r WHERE o.tenant_id=r.tenant_id AND o.organization_id=r.organization_id`},
		{"stale OTP enrollment", `UPDATE identity_mfa.otp_factors SET enrollment_version=enrollment_version+1 WHERE tenant_id=$1 AND user_id=$2 AND state=2`, `UPDATE identity_mfa.otp_factors SET enrollment_version=enrollment_version-1 WHERE tenant_id=$1 AND user_id=$2 AND state=2`},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			changed, err := f.pool.Raw().Exec(ctx, fixture.withdraw, otpTenant, string(actor))
			if err != nil || changed.RowsAffected() != 1 {
				t.Fatal("withdraw exact current native membership or OTP enrollment", err)
			}
			defer func() {
				restored, err := f.pool.Raw().Exec(ctx, fixture.restore, otpTenant, string(actor))
				if err != nil || restored.RowsAffected() != 1 {
					t.Error("restore disposable native read authority", err)
				}
			}()
			call(t, http.MethodGet, getPath, "cookie", http.StatusForbidden)
			call(t, http.MethodGet, memberPath, "cookie", http.StatusForbidden)
		})
		assertGet(t)
	}
	if sessionState() != beforeSessions {
		t.Fatal("read-only organization HTTPS created, renewed or changed native sessions")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.degraded {
		t.Fatal("genuine organization HTTPS witness unexpectedly used degraded safe admission")
	}
}
