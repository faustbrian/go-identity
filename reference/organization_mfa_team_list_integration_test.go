//go:build integration

package reference_test

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strconv"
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

func TestReferencePostgresOrganizationCompletedMFATeamList(t *testing.T) {
	called := false
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaOTPEnrollment: true,
		organizationMFARead: func(t *testing.T, ctx context.Context, f liveStores, credential session.Credential, actor identity.UserID) {
			called = true
			proveOrganizationCompletedMFATeamList(t, ctx, f, credential, actor)
		},
	}, true)
	if !called {
		t.Fatal("team-list consumer never received the genuine completed password/MFA cookie")
	}
}

type organizationMFATeamListPolicy struct {
	actor   identity.UserID
	org     organization.ID
	version uint64
	calls   int
	deny    bool
	after   func()
}

func (p *organizationMFATeamListPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	p.calls++
	version, _ := c.Request.Resource.Attributes["organization.policy-version"].String()
	allowed := !p.deny && c.PolicyRevision == 9 && c.CorrelationID == "organization-mfa-team-list" &&
		c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Subject.ID == authorization.SubjectID(p.actor) &&
		c.Request.Tenant == authorization.TenantID(otpTenant) && c.Request.Action == authorization.Action(organization.ListMyTeams) &&
		c.Request.Resource.Type == "organization" && c.Request.Resource.ID == authorization.ResourceID(p.org) &&
		version == strconv.FormatUint(p.version, 10)
	if p.after != nil {
		p.after()
	}
	if !allowed {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
}

func proveOrganizationCompletedMFATeamList(t *testing.T, ctx context.Context, f liveStores, credential session.Credential, actor identity.UserID) {
	t.Helper()
	if credential.Kind() != session.CredentialCookie || actor == "" {
		t.Fatal("team-list requires the actual completed MFA actor and cookie")
	}
	org, teams := installOrganizationMFATeamListFixture(t, ctx, f, actor)
	native := f.config.Session.Native
	clock := &organizationMFASelfListClock{source: native.Execution.Clock}
	validation := native.Validation
	validation.Clock = clock
	policy := &organizationMFATeamListPolicy{actor: actor, org: org, version: 1}
	config := organizationpg.MFAPasswordReaderConfig{
		Core: organization.Config{
			Clock: clock, MaximumDuration: 4 * time.Second, PolicyID: "organization", PolicyVersion: 9,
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
		Session:       sessionpg.SessionServiceConfig{Repository: native.Execution.Repository, Validation: validation, Profile: f.config.PasswordSignin.Native.Profile},
		Authorization: policy,
	}
	reader, err := organizationpg.NewMFAPasswordReader(f.pool, config)
	if err != nil {
		t.Fatal("compose genuine native password/MFA current-self team list", err)
	}
	request := organization.MFAPasswordListMyTeamsRequest{TenantID: otpTenant, Credential: credential, OrganizationID: org, Limit: 1, CorrelationID: "organization-mfa-team-list"}
	assertPage := func(r organization.MFAPasswordListMyTeamsRequest, expected []organization.ID, continuation bool) organization.View {
		t.Helper()
		page, err := reader.ListMyTeams(ctx, r)
		if err != nil || page.Organization.ID != org || page.Organization.TenantID != otpTenant || page.Organization.Version != policy.version || !page.Organization.Active ||
			page.Actor.UserID != actor || page.Actor.Role != organization.RoleMember || page.Actor.OrganizationID != org || page.Actor.TenantID != otpTenant || !page.Actor.Active ||
			len(page.Teams) != len(expected) || (page.NextTeamCursor != "") != continuation {
			t.Fatal("genuine completed-MFA member lost its bounded current own-team page", err)
		}
		for i, id := range expected {
			if page.Teams[i] != (organization.Team{ID: id, OrganizationID: org, TenantID: otpTenant, Name: "Completed MFA team fixture", Version: 2}) {
				t.Fatal("own-team page did not return the exact committed team snapshot")
			}
		}
		if continuation && (len(expected) == 0 || page.NextTeamCursor != string(expected[len(expected)-1])) {
			t.Fatal("team continuation was not the final returned team ID")
		}
		return page
	}
	assertDenied := func(t *testing.T, r organization.MFAPasswordListMyTeamsRequest, want error) {
		t.Helper()
		page, err := reader.ListMyTeams(ctx, r)
		if !errors.Is(err, want) || !reflect.DeepEqual(page, organization.View{}) {
			t.Fatal("denied native MFA team read disclosed a page or cursor", err)
		}
	}
	first := assertPage(request, []organization.ID{teams[0]}, true)
	continued := request
	continued.Cursor = first.NextTeamCursor
	assertPage(continued, []organization.ID{teams[2]}, false)
	maximum := request
	maximum.Limit = 100
	assertPage(maximum, []organization.ID{teams[0], teams[2]}, false)
	if policy.calls != 3 {
		t.Fatal("native team reads did not use the exact current-self operation policy")
	}
	// The middle team belongs only to the independent owner; the final team
	// retains a removed binding for this actor. Neither is current self authority.
	for _, variant := range []string{"foreign tenant", "foreign organization", "missing cookie", "wrong cookie", "bearer", "overlarge limit"} {
		t.Run(variant, func(t *testing.T) {
			wrong := request
			want := organization.ErrForbidden
			switch variant {
			case "foreign tenant":
				wrong.TenantID = "other-organization-mfa-tenant"
			case "foreign organization":
				wrong.OrganizationID = teams[1]
			case "missing cookie":
				wrong.Credential = session.Credential{}
			case "wrong cookie", "bearer":
				token, err := session.NewToken(32)
				if err != nil {
					t.Fatal(err)
				}
				kind := session.CredentialCookie
				if variant == "bearer" {
					kind = session.CredentialBearer
				}
				wrong.Credential, err = session.NewCredential(kind, token)
				if err != nil {
					t.Fatal(err)
				}
			case "overlarge limit":
				wrong.Limit, want = 101, organization.ErrInvalidInput
			}
			before := policy.calls
			assertDenied(t, wrong, want)
			if policy.calls != before {
				t.Fatal("foreign credential, membership or invalid page reached operation policy")
			}
		})
	}
	policy.deny = true
	assertDenied(t, request, organization.ErrForbidden)
	policy.deny = false
	sessions, err := sessionpg.NewSelectedSessionService(f.pool, sessionpg.SelectedSessionServiceConfig{
		Repository: config.Session.Repository, Validation: validation,
		Admission: sessionpg.SelectedSessionAdmissionConfig{MFAPassword: &config.Session.Profile},
	})
	if err != nil {
		t.Fatal(err)
	}
	original, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || original.ValidateAt(clock.Now()) != nil {
		t.Fatal("genuine completed-MFA session unavailable before original deadline boundary", err)
	}
	policy.after = func() { clock.offset.Store(int64(21 * time.Second)) }
	assertDenied(t, request, organization.ErrForbidden)
	policy.after = nil
	fresh, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || fresh.ValidateAt(clock.Now()) != nil || original.ValidateAt(clock.Now()) == nil ||
		!fresh.ValidUntil().After(original.ValidUntil()) || !reflect.DeepEqual(fresh.Session, original.Session) {
		t.Fatal("fresh native authentication did not isolate the expired original observation", err)
	}
	clock.offset.Store(0)
	assertPage(request, []organization.ID{teams[0]}, true)

	t.Run("stale genuine factor authority", func(t *testing.T) {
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
		before := policy.calls
		assertDenied(t, request, organization.ErrForbidden)
		if policy.calls != before {
			t.Fatal("stale factor authority reached team policy")
		}
	})
	assertPage(request, []organization.ID{teams[0]}, true)
	removeOrganizationMFASelfListMember(t, ctx, f, org, actor)
	policy.version = 2
	before := policy.calls
	assertDenied(t, request, organization.ErrForbidden)
	if policy.calls != before {
		t.Fatal("old team bindings preserved removed organization membership authority")
	}
}

func installOrganizationMFATeamListFixture(t *testing.T, ctx context.Context, f liveStores, actor identity.UserID) (organization.ID, []organization.ID) {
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
	installOrganizationMFAReadFixture(t, ctx, f, org, actor, owner)
	history, err := (organizationpg.TeamMigrationSource{Version: 2}).Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("load existing native team history", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("install existing native teams in the genuine OTP graph", err)
	}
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
	// Only organization/team storage facts are seeded. Every authentication,
	// password, enrolled factor and session row comes from the genuine graph.
	for i, team := range teams {
		user, state, version := actor, "active", uint64(1)
		teamVersion := uint64(2)
		if i == 1 {
			user = owner
		}
		if i == 3 {
			state, version = "removed", 2
			teamVersion = 3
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
