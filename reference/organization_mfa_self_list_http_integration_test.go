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
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresOrganizationCompletedMFASelfListHTTPS(t *testing.T) {
	proof := &organizationMFASelfListHTTPProof{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaOTPEnrollment: true,
		organizationMFAReadHTTP: proof, organizationMFASelfListHTTP: true,
	}, true)
	proof.mu.Lock()
	defer proof.mu.Unlock()
	if !proof.called || proof.degraded {
		t.Fatal("organization self-list HTTPS never used the genuine completed OTP session with normal safe admission")
	}
}

type organizationMFASelfListHTTPProof struct {
	mu               sync.Mutex
	base             authorization.Service
	actor            identity.UserID
	versions         map[organization.ID]uint64
	denied           map[organization.ID]bool
	seen             map[organization.ID]int
	called, degraded bool
	toolkit          *referenceOrganizationMFASelfListToolkit
}

func (w *organizationMFASelfListHTTPProof) observeOriginalOTPSignin(response *http.Response) {
	if w.toolkit != nil {
		w.toolkit.signin = response
	}
}

func (w *organizationMFASelfListHTTPProof) authorize(base authorization.Service) authorization.Service {
	w.base = base
	return w
}

func (w *organizationMFASelfListHTTPProof) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if !strings.HasPrefix(string(c.Request.Action), "identity.organization.") {
		return w.base.Decide(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	id := organization.ID(c.Request.Resource.ID)
	if w.seen != nil {
		w.seen[id]++
	}
	version, _ := c.Request.Resource.Attributes["organization.policy-version"].String()
	allowed := w.called && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectUser &&
		c.Request.Subject.ID == authorization.SubjectID(w.actor) && c.Request.Tenant == authorization.TenantID(otpTenant) &&
		c.Request.Action == authorization.Action(organization.ListOrganizations) && c.Request.Resource.Type == "organization" &&
		w.versions[id] != 0 && version == strconv.FormatUint(w.versions[id], 10) &&
		c.CorrelationID == string(organization.ListOrganizations) && !w.denied[id]
	if !allowed {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
}

func (w *organizationMFASelfListHTTPProof) selection() reference.OrganizationMFAReadConfiguration {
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
		SafeNamespace: "reference-organization-mfa-self-list", EmergencyMaximumKeys: 64,
		Degraded: func(ctx context.Context, _ identityhttp.SafeRateEvent) error {
			w.mu.Lock()
			w.degraded = true
			w.mu.Unlock()
			return ctx.Err()
		},
	}
}

func (w *organizationMFASelfListHTTPProof) prove(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base string, credential session.Credential, actor identity.UserID, cookie *http.Cookie) {
	t.Helper()
	wantCookie, err := f.config.Session.Native.Cookie.DeletionAttributes()
	if err != nil || !strings.HasPrefix(base, "https://") || cookie == nil || cookie.Name != wantCookie.Name ||
		!cookie.Secure || !cookie.HttpOnly || cookie.Path != wantCookie.Path || cookie.Domain != wantCookie.Domain || actor == "" {
		t.Fatal("self-list requires the exact native secure OTP session cookie over HTTPS")
	}
	token, err := session.ParseToken(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	fromCookie, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	native := f.config.Session.Native
	keys := native.Validation.LookupKeys
	if len(keys) == 0 || credential.Kind() != session.CredentialCookie {
		t.Fatal("original completed OTP cookie credential is unavailable")
	}
	originalDigest, err := credential.Digest(keys[0], otpTenant)
	if err != nil {
		t.Fatal(err)
	}
	cookieDigest, err := fromCookie.Digest(keys[0], otpTenant)
	if err != nil || originalDigest != cookieDigest {
		t.Fatal("HTTP fixture replaced the genuine completed OTP credential", err)
	}
	ids := seedOrganizationMFASelfListFixture(t, ctx, f, actor)
	w.mu.Lock()
	w.actor, w.called = actor, true
	w.versions, w.denied, w.seen = make(map[organization.ID]uint64), map[organization.ID]bool{ids[1]: true}, make(map[organization.ID]int)
	for _, id := range ids {
		w.versions[id] = 1
	}
	w.mu.Unlock()

	core := w.selection().Core
	core.Clock = native.Execution.Clock
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	reader, err := organizationpg.NewMFAPasswordReader(f.pool, organizationpg.MFAPasswordReaderConfig{
		Core: core, Authorization: w,
		Session: sessionpg.SessionServiceConfig{
			Repository: native.Execution.Repository, Validation: validation, Profile: f.config.PasswordSignin.Native.Profile,
		},
	})
	if err != nil {
		t.Fatal("compose native cursor custody comparison", err)
	}
	nativeFirst, err := reader.ListOrganizations(ctx, organization.MFAPasswordListOrganizationsRequest{
		TenantID: otpTenant, Credential: credential, Limit: 1, CorrelationID: string(organization.ListOrganizations),
	})
	if err != nil || len(nativeFirst.Organizations) != 1 || nativeFirst.Organizations[0].ID != ids[0] || nativeFirst.NextCursor == "" {
		t.Fatal("genuine native self-list did not provide its bounded continuation", err)
	}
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
		t.Fatal("genuine completed OTP session is absent from native storage")
	}
	wrongToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wrongWire, err := wrongToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	browser := *client
	browser.Jar = nil
	call := func(method, path, transport string, want int) organizationhttp.OrganizationListResponse {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		switch transport {
		case "cookie":
			r.AddCookie(cookie)
		case "wrong cookie":
			wrong := *cookie
			wrong.Value = wrongWire
			r.AddCookie(&wrong)
		case "bearer":
			r.Header.Set("Authorization", "Bearer "+cookie.Value)
		case "none":
		default:
			t.Fatal("unknown witness transport")
		}
		response, err := browser.Do(r)
		if err != nil {
			t.Fatal("organization self-list HTTPS request failed", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 1<<20 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			response.StatusCode != want || response.Header.Get("Set-Cookie") != "" || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("self-list HTTPS status, credential issuance or response custody failed", method, path, response.StatusCode, want)
		}
		for _, private := range []string{cookie.Value, wrongWire, string(actor), otpTenant, "tenantID", "userID", "membership", "authority", "credential", "factor"} {
			if bytes.Contains(body, []byte(private)) {
				t.Fatal("self-list response disclosed private authentication or membership state")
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
	assertPage := func(path string, expected []int, cursor organization.OrganizationCursor) organizationhttp.OrganizationListResponse {
		t.Helper()
		out := call(http.MethodGet, path, "cookie", http.StatusOK)
		want := make([]organizationhttp.OrganizationView, len(expected))
		for i, index := range expected {
			want[i] = organizationhttp.OrganizationView{ID: ids[index], Name: "Completed MFA self-list fixture", Slug: "mfa-self-list-" + strconv.Itoa(index), Version: 1}
		}
		if !reflect.DeepEqual(out.Organizations, want) || out.NextCursor != cursor {
			t.Fatal("HTTP self-list changed its exact current page, order or native continuation")
		}
		return out
	}
	first := assertPage(listPath, []int{0}, nativeFirst.NextCursor)
	continuedPath := listPath + "&cursor=" + url.QueryEscape(string(first.NextCursor))
	assertPage(continuedPath, []int{2}, "")
	if w.toolkit != nil {
		w.toolkit.prove(t, ctx, base, wantCookie, cookie, ids[0], ids[2], first.NextCursor)
	}
	call(http.MethodGet, listPath, "none", http.StatusForbidden)
	call(http.MethodGet, listPath, "wrong cookie", http.StatusForbidden)
	call(http.MethodGet, listPath, "bearer", http.StatusBadRequest)
	call(http.MethodGet, listPath+"&tenantID=other-organization-mfa-tenant", "cookie", http.StatusBadRequest)
	call(http.MethodGet, listPath+"&userID="+url.QueryEscape(string(actor)), "cookie", http.StatusBadRequest)
	for _, disabled := range []struct{ method, path string }{
		{http.MethodGet, "/v1/organization/get?organizationID=" + url.QueryEscape(string(ids[0]))},
		{http.MethodGet, "/v1/organization/member/list?organizationID=" + url.QueryEscape(string(ids[0])) + "&limit=1"},
		{http.MethodGet, "/v1/organization/active-get"},
		{http.MethodPost, "/v1/organization/create"},
		{http.MethodPost, "/v1/organization/member/add"},
	} {
		call(disabled.method, disabled.path, "cookie", http.StatusNotFound)
	}
	w.mu.Lock()
	w.denied[ids[0]], w.denied[ids[2]] = true, true
	w.mu.Unlock()
	assertPage(listPath, nil, "")
	assertPage(continuedPath, nil, "")
	w.mu.Lock()
	delete(w.denied, ids[0])
	delete(w.denied, ids[2])
	w.mu.Unlock()
	assertPage(listPath, []int{0}, first.NextCursor)
	removeOrganizationMFASelfListMember(t, ctx, f, ids[0], actor)
	w.mu.Lock()
	w.versions[ids[0]] = 2
	beforeRemoved := w.seen[ids[0]]
	w.mu.Unlock()
	assertPage(listPath, []int{2}, "")
	assertPage(continuedPath, []int{2}, "")
	if sessionState() != beforeSessions {
		t.Fatal("read-only self-list created, renewed or changed native sessions")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen[ids[0]] != beforeRemoved || w.seen[ids[1]] == 0 || w.seen[ids[2]] == 0 || w.seen[ids[3]] != 0 || w.seen[ids[4]] != 0 || w.degraded {
		t.Fatal("self-list retained removed authority, bypassed current policy or admitted unrelated organizations")
	}
}
