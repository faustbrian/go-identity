//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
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

func TestReferencePostgresOrganizationCompletedMFATeamListHTTPS(t *testing.T) {
	proof := &organizationMFATeamListHTTPProof{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaOTPEnrollment: true,
		organizationMFAReadHTTP: proof, organizationMFATeamListHTTP: true,
	}, true)
	proof.mu.Lock()
	defer proof.mu.Unlock()
	if !proof.called || proof.seen == 0 || proof.degraded {
		t.Fatal("own-team HTTPS never used the genuine completed OTP session with normal safe admission")
	}
}

type organizationMFATeamListHTTPProof struct {
	mu               sync.Mutex
	base             authorization.Service
	actor            identity.UserID
	org              organization.ID
	version          uint64
	seen             int
	called, degraded bool
	deny             bool
}

func (w *organizationMFATeamListHTTPProof) authorize(base authorization.Service) authorization.Service {
	w.base = base
	return w
}

func (w *organizationMFATeamListHTTPProof) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if !strings.HasPrefix(string(c.Request.Action), "identity.organization.") {
		return w.base.Decide(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seen++
	version, _ := c.Request.Resource.Attributes["organization.policy-version"].String()
	allowed := w.called && !w.deny && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectUser &&
		c.Request.Subject.ID == authorization.SubjectID(w.actor) && c.Request.Tenant == authorization.TenantID(otpTenant) &&
		c.Request.Action == authorization.Action(organization.ListMyTeams) && c.Request.Resource.Type == "organization" &&
		c.Request.Resource.ID == authorization.ResourceID(w.org) && version == strconv.FormatUint(w.version, 10) &&
		c.CorrelationID == string(organization.ListMyTeams)
	if !allowed {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
}

func (w *organizationMFATeamListHTTPProof) selection() reference.OrganizationMFAReadConfiguration {
	return reference.OrganizationMFAReadConfiguration{
		Core: organization.Config{
			MaximumDuration: 4 * time.Second, PolicyID: "organization", PolicyVersion: 9,
			MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000,
			Teams: organization.TeamConfig{Version: 1, MaximumTeams: 10, MaximumMembers: 100},
			ValidateCanonicalID: func(ctx context.Context, id organization.ID) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				_, err := identity.ParseSubjectID(string(id))
				return err
			},
		},
		SafeNamespace: "reference-organization-mfa-team-list", EmergencyMaximumKeys: 64,
		Degraded: func(ctx context.Context, _ identityhttp.SafeRateEvent) error {
			w.mu.Lock()
			w.degraded = true
			w.mu.Unlock()
			return ctx.Err()
		},
	}
}

func (w *organizationMFATeamListHTTPProof) prove(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base string, credential session.Credential, actor identity.UserID, cookie *http.Cookie) {
	t.Helper()
	native := f.config.Session.Native
	wantCookie, err := native.Cookie.DeletionAttributes()
	if err != nil || !strings.HasPrefix(base, "https://") || cookie == nil || cookie.Name != wantCookie.Name ||
		!cookie.Secure || !cookie.HttpOnly || cookie.Path != wantCookie.Path || cookie.Domain != wantCookie.Domain || actor == "" {
		t.Fatal("own-team read requires the exact native secure OTP session cookie over HTTPS")
	}
	external := os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_MFA_MY_TEAMS_BINARY")
	if external != "" && (!referenceAdminInventoryLoopbackOrigin(base) || cookie.Raw == "") {
		t.Fatal("external own-team read requires the original verified loopback browser fixture")
	}
	token, err := session.ParseToken(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	fromCookie, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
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
	org, teams := seedOrganizationMFATeamListHTTPFixture(t, ctx, f, actor)
	w.mu.Lock()
	w.actor, w.org, w.version, w.called = actor, org, 1, true
	w.mu.Unlock()
	core := w.selection().Core
	core.Clock = native.Execution.Clock
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	reader, err := organizationpg.NewMFAPasswordReader(f.pool, organizationpg.MFAPasswordReaderConfig{
		Core: core, Authorization: w,
		Session: sessionpg.SessionServiceConfig{Repository: native.Execution.Repository, Validation: validation, Profile: f.config.PasswordSignin.Native.Profile},
	})
	if err != nil {
		t.Fatal("compose exact native own-team page comparison", err)
	}
	nativePage, err := reader.ListMyTeams(ctx, organization.MFAPasswordListMyTeamsRequest{
		TenantID: otpTenant, Credential: credential, OrganizationID: org, Limit: 1, CorrelationID: string(organization.ListMyTeams),
	})
	if err != nil || len(nativePage.Teams) != 1 || nativePage.Teams[0].ID != teams[0] || nativePage.NextTeamCursor != string(teams[0]) || nativePage.Actor.UserID != actor || nativePage.Actor.Role != organization.RoleMember {
		t.Fatal("genuine native ordinary member did not provide its exact own-team page", err)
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
	var peerCertificate []byte
	call := func(method, path, transport string, want int) organizationhttp.TeamListResponse {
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
			t.Fatal("own-team HTTPS request failed", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 1<<20 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			response.StatusCode != want || response.Header.Get("Set-Cookie") != "" || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("own-team HTTPS status, credential issuance or response custody failed", method, path, response.StatusCode, want)
		}
		for _, private := range []string{cookie.Value, wrongWire, string(actor), otpTenant, "tenantID", "userID", "membership", "authority", "credential", "factor"} {
			if bytes.Contains(body, []byte(private)) {
				t.Fatal("own-team response disclosed private authentication or membership state")
			}
		}
		var out organizationhttp.TeamListResponse
		if want == http.StatusNotFound {
			return out
		}
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("own-team response lost no-store custody")
		}
		if want != http.StatusOK {
			var failure map[string]string
			if json.Unmarshal(body, &failure) != nil || len(failure) != 1 || failure["error"] == "" {
				t.Fatal("denied own-team read disclosed a partial page or cursor")
			}
			return out
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&out) != nil || out.Teams == nil || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("own-team read did not return its closed safe team projection")
		}
		if external != "" && peerCertificate == nil {
			peerCertificate = pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: response.TLS.VerifiedChains[0][0].Raw,
			})
		}
		return out
	}
	listPath := "/v1/organization/team/list-mine?organizationID=" + url.QueryEscape(string(org)) + "&limit=1"
	assertPage := func(path string, expected []int, cursor string) organizationhttp.TeamListResponse {
		t.Helper()
		out := call(http.MethodGet, path, "cookie", http.StatusOK)
		want := make([]organizationhttp.TeamView, len(expected))
		for i, index := range expected {
			want[i] = organizationhttp.TeamView{ID: teams[index], Name: "Completed MFA team fixture", Version: 2}
		}
		if out.OrganizationVersion != 1 || !reflect.DeepEqual(out.Teams, want) || out.NextCursor != cursor {
			t.Fatal("HTTP own-team read changed the exact native page or continuation")
		}
		return out
	}
	first := assertPage(listPath, []int{0}, nativePage.NextTeamCursor)
	continued := listPath + "&cursor=" + url.QueryEscape(first.NextCursor)
	assertPage(continued, []int{2}, "")
	if external != "" {
		fixture := struct {
			Origin, Certificate, SigninSetCookie, CookieName, OrganizationID, FirstTeamID, SecondTeamID, FirstCursor string
			SameSite                                                                                                 int
		}{
			Origin: base, Certificate: string(peerCertificate), SigninSetCookie: cookie.Raw,
			CookieName: wantCookie.Name, SameSite: int(wantCookie.SameSite),
			OrganizationID: string(org), FirstTeamID: string(teams[0]), SecondTeamID: string(teams[2]), FirstCursor: first.NextCursor,
		}
		runExternalAdminConsumer(t, ctx, external, fixture, "TestReferenceOrganizationMFAMyTeamsLoopback",
			"IDENTITYTEST_REFERENCE_ORGANIZATION_MFA_MY_TEAMS_STDIN",
			"identitytest completed MFA organization teams verified", "reference_organization_mfa_my_teams_test.go:")
	}
	assertPage(listPath+"&cursor="+url.QueryEscape(string(teams[2])), nil, "")
	call(http.MethodGet, listPath, "none", http.StatusForbidden)
	call(http.MethodGet, listPath, "wrong cookie", http.StatusForbidden)
	call(http.MethodGet, listPath, "bearer", http.StatusBadRequest)
	call(http.MethodGet, listPath+"&tenantID=other-organization-mfa-tenant", "cookie", http.StatusBadRequest)
	call(http.MethodGet, listPath+"&userID="+url.QueryEscape(string(actor)), "cookie", http.StatusBadRequest)
	for _, disabled := range []struct{ method, path string }{
		{http.MethodGet, "/v1/organization/get?organizationID=" + url.QueryEscape(string(org))},
		{http.MethodGet, "/v1/organization/member/list?organizationID=" + url.QueryEscape(string(org)) + "&limit=1"},
		{http.MethodGet, "/v1/organization/list?limit=1"},
		{http.MethodGet, "/v1/organization/team/list?organizationID=" + url.QueryEscape(string(org)) + "&limit=1"},
		{http.MethodPost, "/v1/organization/team/member-add"},
	} {
		call(disabled.method, disabled.path, "cookie", http.StatusNotFound)
	}
	w.mu.Lock()
	w.deny = true
	w.mu.Unlock()
	call(http.MethodGet, listPath, "cookie", http.StatusForbidden)
	w.mu.Lock()
	w.deny = false
	w.mu.Unlock()
	assertPage(listPath, []int{0}, first.NextCursor)
	func() {
		changed, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(actor))
		if err != nil || changed.RowsAffected() != 1 {
			t.Fatal("withdraw exact genuine factor authority", err)
		}
		defer func() {
			restored, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version-1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(actor))
			if err != nil || restored.RowsAffected() != 1 {
				t.Error("restore disposable genuine factor fixture", err)
			}
		}()
		w.mu.Lock()
		before := w.seen
		w.mu.Unlock()
		call(http.MethodGet, listPath, "cookie", http.StatusForbidden)
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.seen != before {
			t.Fatal("stale genuine MFA factor reached team policy")
		}
	}()
	assertPage(listPath, []int{0}, first.NextCursor)
	removeOrganizationMFASelfListMember(t, ctx, f, org, actor)
	w.mu.Lock()
	w.version = 2
	beforeRemoved := w.seen
	w.mu.Unlock()
	call(http.MethodGet, listPath, "cookie", http.StatusForbidden)
	call(http.MethodGet, continued, "cookie", http.StatusForbidden)
	if sessionState() != beforeSessions {
		t.Fatal("read-only own-team listing created, renewed or changed native sessions")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen != beforeRemoved || w.degraded {
		t.Fatal("HTTP own-team read retained removed membership or used degraded admission")
	}
}

func seedOrganizationMFATeamListHTTPFixture(t *testing.T, ctx context.Context, f liveStores, actor identity.UserID) (organization.ID, []organization.ID) {
	t.Helper()
	newID := func() organization.ID {
		t.Helper()
		id, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		return organization.ID(id)
	}
	org, owner := newID(), identity.UserID(newID())
	seedOrganizationMFAReadFixture(t, ctx, f, org, actor, owner)
	teams := []organization.ID{newID(), newID(), newID(), newID()}
	sort.Slice(teams, func(i, j int) bool { return teams[i] < teams[j] })
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, user := range []identity.UserID{actor, owner} {
		scope, err := organizationpg.OrganizationAuthorityScope(otpTenant, org, user)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := authority.InitializeAuthority(ctx, tx, scope, time.Second); err != nil {
			t.Fatal("initialize fixture membership's native organization epoch", err)
		}
	}
	// The selected composer owns migrations. Reuse the native witness's bounded
	// ordinary-member/owner team snapshots, never authentication or session rows.
	for i, team := range teams {
		user, state, version := actor, "active", uint64(1)
		teamVersion := uint64(2)
		if i == 1 {
			user = owner
		}
		if i == 3 {
			state, version, teamVersion = "removed", 2, 3
		}
		if _, err := tx.Exec(ctx, `INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) VALUES($1,$2,$3,'Completed MFA team fixture',$4)`, otpTenant, string(org), string(team), teamVersion); err != nil {
			t.Fatal("seed existing native team snapshot", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version) VALUES($1,$2,$3,$4,$5,$6,1)`, otpTenant, string(org), string(team), string(user), state, version); err != nil {
			t.Fatal("seed exact compatible team admission or removal tombstone", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit bounded native team/member fixture", err)
	}
	return org, teams
}
