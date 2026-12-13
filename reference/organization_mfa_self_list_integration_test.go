//go:build integration

package reference_test

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestReferencePostgresOrganizationCompletedMFASelfList(t *testing.T) {
	called := false
	witness := func(t *testing.T, ctx context.Context, f liveStores, credential session.Credential, actor identity.UserID) {
		called = true
		proveOrganizationCompletedMFASelfList(t, ctx, f, credential, actor)
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaOTPEnrollment: true, organizationMFARead: witness,
	}, true)
	if !called {
		t.Fatal("self-list consumer never received the genuine completed password/MFA cookie")
	}
}

type organizationMFASelfListClock struct {
	source interface{ Now() time.Time }
	offset atomic.Int64
}

func (c *organizationMFASelfListClock) Now() time.Time {
	return c.source.Now().Add(time.Duration(c.offset.Load()))
}

type organizationMFASelfListPolicy struct {
	actor    identity.UserID
	versions map[organization.ID]uint64
	denied   map[organization.ID]bool
	seen     map[organization.ID]int
	after    func(organization.ID)
}

func (p *organizationMFASelfListPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	id := organization.ID(c.Request.Resource.ID)
	version, _ := c.Request.Resource.Attributes["organization.policy-version"].String()
	p.seen[id]++
	allowed := c.PolicyRevision == 9 && c.CorrelationID == "organization-mfa-self-list" &&
		c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Subject.ID == authorization.SubjectID(p.actor) &&
		c.Request.Tenant == authorization.TenantID(otpTenant) && c.Request.Action == authorization.Action(organization.ListOrganizations) &&
		c.Request.Resource.Type == "organization" && p.versions[id] != 0 &&
		version == strconv.FormatUint(p.versions[id], 10) && !p.denied[id]
	if p.after != nil {
		p.after(id)
	}
	if !allowed {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
}

func proveOrganizationCompletedMFASelfList(t *testing.T, ctx context.Context, f liveStores, credential session.Credential, actor identity.UserID) {
	t.Helper()
	if credential.Kind() != session.CredentialCookie || actor == "" {
		t.Fatal("self-list requires the actual completed MFA actor and cookie")
	}
	ids := installOrganizationMFASelfListFixture(t, ctx, f, actor)
	native := f.config.Session.Native
	clock := &organizationMFASelfListClock{source: native.Execution.Clock}
	validation := native.Validation
	validation.Clock = clock
	policy := &organizationMFASelfListPolicy{
		actor: actor, versions: make(map[organization.ID]uint64),
		denied: map[organization.ID]bool{ids[1]: true}, seen: make(map[organization.ID]int),
	}
	for _, id := range ids {
		policy.versions[id] = 1
	}
	config := organizationpg.MFAPasswordReaderConfig{
		Core: organization.Config{
			Clock: clock, MaximumDuration: 4 * time.Second, PolicyID: "organization", PolicyVersion: 9,
			MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000,
			ValidateCanonicalID: func(ctx context.Context, id organization.ID) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				_, err := identity.ParseSubjectID(string(id))
				return err
			},
		},
		Session: sessionpg.SessionServiceConfig{
			Repository: native.Execution.Repository, Validation: validation,
			Profile: f.config.PasswordSignin.Native.Profile,
		},
		Authorization: policy,
	}
	reader, err := organizationpg.NewMFAPasswordReader(f.pool, config)
	if err != nil {
		t.Fatal("compose genuine native password/MFA organization self-list", err)
	}
	request := organization.MFAPasswordListOrganizationsRequest{
		TenantID: otpTenant, Credential: credential, Limit: 1, CorrelationID: "organization-mfa-self-list",
	}
	assertPage := func(r organization.MFAPasswordListOrganizationsRequest, expected []organization.ID, continuation bool) organization.ListOrganizationsResult {
		t.Helper()
		page, err := reader.ListOrganizations(ctx, r)
		if err != nil || len(page.Organizations) != len(expected) || (page.NextCursor != "") != continuation {
			t.Fatal("current self-list lost its exact bounded page or continuation", err)
		}
		for i, id := range expected {
			want := organization.Organization{
				ID: id, TenantID: otpTenant, Slug: "mfa-self-list-" + strconv.Itoa(sort.Search(len(ids), func(j int) bool { return ids[j] >= id })),
				Name: "Completed MFA self-list fixture", Active: true, Version: policy.versions[id],
			}
			if page.Organizations[i] != want {
				t.Fatal("self-list did not return the exact committed organization snapshot")
			}
		}
		return page
	}
	assertDenied := func(t *testing.T, r organization.MFAPasswordListOrganizationsRequest, want error) {
		t.Helper()
		page, err := reader.ListOrganizations(ctx, r)
		if !errors.Is(err, want) || !reflect.DeepEqual(page, organization.ListOrganizationsResult{}) {
			t.Fatal("denied self-list disclosed a partial page or cursor", err)
		}
	}
	first := assertPage(request, []organization.ID{ids[0]}, true)
	continued := request
	continued.Cursor = first.NextCursor
	assertPage(continued, []organization.ID{ids[2]}, false)
	maximumPage := request
	maximumPage.Limit = 200
	assertPage(maximumPage, []organization.ID{ids[0], ids[2]}, false)
	if policy.seen[ids[0]] == 0 || policy.seen[ids[1]] == 0 || policy.seen[ids[2]] == 0 || policy.seen[ids[3]] != 0 || policy.seen[ids[4]] != 0 {
		t.Fatal("self-list did not filter to the actor's current active memberships before policy")
	}

	for _, variant := range []string{"invalid cursor", "foreign tenant", "zero limit", "overlarge limit", "missing cookie"} {
		t.Run(variant, func(t *testing.T) {
			wrong := request
			want := organization.ErrInvalidInput
			switch variant {
			case "invalid cursor":
				wrong.Cursor = "invalid"
			case "foreign tenant":
				wrong.TenantID = "other-organization-mfa-tenant"
				want = organization.ErrForbidden
			case "zero limit":
				wrong.Limit = 0
			case "overlarge limit":
				wrong.Limit = 201
			case "missing cookie":
				wrong.Credential = session.Credential{}
				want = organization.ErrForbidden
			}
			assertDenied(t, wrong, want)
		})
	}
	foreignConfig := config
	foreignConfig.Core.PolicyID = "other-organization-policy"
	foreignReader, err := organizationpg.NewMFAPasswordReader(f.pool, foreignConfig)
	if err != nil {
		t.Fatal(err)
	}
	foreignPage, err := foreignReader.ListOrganizations(ctx, request)
	if err != nil || foreignPage.NextCursor == "" {
		t.Fatal("obtain a genuine continuation from the other deployed policy", err)
	}
	foreignCursor := request
	foreignCursor.Cursor = foreignPage.NextCursor
	assertDenied(t, foreignCursor, organization.ErrInvalidInput)

	delete(policy.denied, ids[1])
	policy.denied[ids[0]] = true
	assertPage(request, []organization.ID{ids[1]}, true)
	delete(policy.denied, ids[0])
	policy.denied[ids[1]] = true
	removeOrganizationMFASelfListMember(t, ctx, f, ids[0], actor)
	policy.versions[ids[0]] = 2
	beforeRemoved := policy.seen[ids[0]]
	assertPage(request, []organization.ID{ids[2]}, false)
	assertPage(continued, []organization.ID{ids[2]}, false)
	if policy.seen[ids[0]] != beforeRemoved {
		t.Fatal("a prior page or cursor retained removed membership authority")
	}
	policy.after = func(id organization.ID) {
		if id == ids[2] {
			policy.denied[id] = true
		}
	}
	assertDenied(t, request, organization.ErrForbidden)
	policy.after = nil
	delete(policy.denied, ids[2])
	assertPage(request, []organization.ID{ids[2]}, false)

	sessions, err := sessionpg.NewSelectedSessionService(f.pool, sessionpg.SelectedSessionServiceConfig{
		Repository: config.Session.Repository, Validation: validation,
		Admission: sessionpg.SelectedSessionAdmissionConfig{MFAPassword: &config.Session.Profile},
	})
	if err != nil {
		t.Fatal(err)
	}
	original, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || original.ValidateAt(clock.Now()) != nil {
		t.Fatal("original genuine session is unavailable before freshness boundary", err)
	}
	// ListOrganizations must retain its first observation's 20-second bound,
	// even though its final native authentication can read fresh authority.
	policy.after = func(organization.ID) { clock.offset.Store(int64(21 * time.Second)) }
	assertDenied(t, request, organization.ErrForbidden)
	policy.after = nil
	fresh, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || fresh.ValidateAt(clock.Now()) != nil || original.ValidateAt(clock.Now()) == nil ||
		!fresh.ValidUntil().After(original.ValidUntil()) || !reflect.DeepEqual(fresh.Session, original.Session) {
		t.Fatal("fresh read did not preserve the unchanged session while expiring original observation", err)
	}
	clock.offset.Store(0)
	assertPage(request, []organization.ID{ids[2]}, false)
	policy.denied[ids[2]] = true
	assertPage(request, nil, false)
}

func installOrganizationMFASelfListFixture(t *testing.T, ctx context.Context, f liveStores, actor identity.UserID) []organization.ID {
	t.Helper()
	history, err := (organizationpg.MigrationSource{Version: 1}).Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("load native organization migration", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("install native organization history in the OTP graph", err)
	}
	return seedOrganizationMFASelfListFixture(t, ctx, f, actor)
}

func seedOrganizationMFASelfListFixture(t *testing.T, ctx context.Context, f liveStores, actor identity.UserID) []organization.ID {
	t.Helper()
	ownerID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	owner := identity.UserID(ownerID)
	ids := make([]organization.ID, 5)
	for i := range ids {
		id, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = organization.ID(id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// This unrelated owner supplies only the membership FK/last-owner fixture;
	// the actor and every authentication/session row come from the real graph.
	if _, err := tx.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, otpTenant, string(owner)); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		state, count := "active", 2
		if i == 3 {
			count = 1
		}
		if i == 4 {
			state = "archived"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count) VALUES($1,$2,$3,'Completed MFA self-list fixture',$4,1,$5,1)`, otpTenant, string(id), "mfa-self-list-"+strconv.Itoa(i), state, count); err != nil {
			t.Fatal(err)
		}
		members := []identity.UserID{owner}
		if i != 3 {
			members = append(members, actor)
		}
		for _, user := range members {
			role := organization.RoleMember
			if user == owner {
				role = organization.RoleOwner
			}
			if _, err := tx.Exec(ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) VALUES($1,$2,$3,$4,'active',1,1)`, otpTenant, string(id), string(user), string(role)); err != nil {
				t.Fatal(err)
			}
			scope, err := organizationpg.OrganizationAuthorityScope(otpTenant, id, user)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := authority.InitializeAuthority(ctx, tx, scope, time.Second); err != nil {
				t.Fatal("initialize only the fixture membership's native scoped epoch", err)
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit bounded organization/member fixture", err)
	}
	return ids
}

func removeOrganizationMFASelfListMember(t *testing.T, ctx context.Context, f liveStores, id organization.ID, actor identity.UserID) {
	t.Helper()
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	changed, err := tx.Exec(ctx, `WITH removed AS (
UPDATE organization.memberships SET state='removed',version=version+1,authorization_version=authorization_version+1
WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active' RETURNING tenant_id,organization_id
) UPDATE organization.organizations o SET member_count=member_count-1,version=version+1
FROM removed r WHERE o.tenant_id=r.tenant_id AND o.organization_id=r.organization_id`, otpTenant, string(id), string(actor))
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("withdraw exact fixture membership", err)
	}
	scope, err := organizationpg.OrganizationAuthorityScope(otpTenant, id, actor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.AdvanceAuthority(ctx, tx, scope, 1, time.Second); err != nil {
		t.Fatal("invalidate removed fixture membership in its native scoped authority", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
