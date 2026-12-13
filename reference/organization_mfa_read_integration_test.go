//go:build integration

package reference_test

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestReferencePostgresOrganizationCompletedMFARead(t *testing.T) {
	called := false
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true,
		mfaOTPEnrollment: true,
		organizationMFARead: func(t *testing.T, ctx context.Context, f liveStores, credential session.Credential, actor identity.UserID) {
			called = true
			proveOrganizationCompletedMFARead(t, ctx, f, credential, actor)
		},
	}, true)
	if !called {
		t.Fatal("organization consumer never received the actual completed OTP session")
	}
}

type organizationMFAReadPolicy struct {
	tenant    identity.TenantID
	actor     identity.UserID
	org       organization.ID
	only      organization.Operation
	calls     int
	get, list bool
}

func (p *organizationMFAReadPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	p.calls++
	action := organization.Operation(c.Request.Action)
	version, _ := c.Request.Resource.Attributes["organization.policy-version"].String()
	allowed := c.PolicyRevision == 9 && c.CorrelationID == "organization-mfa-read" &&
		c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Subject.ID == authorization.SubjectID(p.actor) &&
		c.Request.Tenant == authorization.TenantID(p.tenant) && c.Request.Resource.Type == "organization" &&
		c.Request.Resource.ID == authorization.ResourceID(p.org) && version == "1" &&
		(action == organization.Get || action == organization.ListMembers) && (p.only == "" || p.only == action)
	if !allowed {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	p.get = p.get || action == organization.Get
	p.list = p.list || action == organization.ListMembers
	return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
}

func proveOrganizationCompletedMFARead(t *testing.T, ctx context.Context, f liveStores, credential session.Credential, actor identity.UserID) {
	t.Helper()
	orgID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	ownerID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	org, owner := organization.ID(orgID), identity.UserID(ownerID)
	installOrganizationMFAReadFixture(t, ctx, f, org, actor, owner)

	native := f.config.Session.Native
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	policy := &organizationMFAReadPolicy{tenant: otpTenant, actor: actor, org: org}
	reader, err := organizationpg.NewMFAPasswordReader(f.pool, organizationpg.MFAPasswordReaderConfig{
		Core: organization.Config{
			Clock: native.Execution.Clock, MaximumDuration: 4 * time.Second,
			PolicyID: "organization", PolicyVersion: 9,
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
	})
	if err != nil {
		t.Fatal("compose genuine PostgreSQL organization MFA reader", err)
	}
	request := organization.MFAPasswordReadRequest{
		TenantID: otpTenant, Credential: credential, OrganizationID: org,
		CorrelationID: "organization-mfa-read",
	}
	assertCurrent := func(t *testing.T) {
		t.Helper()
		view, err := reader.Get(ctx, request)
		if err != nil || view.Organization.ID != org || view.Organization.TenantID != otpTenant || !view.Organization.Active ||
			view.Organization.Version != 1 || view.OwnerCount != 1 || view.Actor.UserID != actor || !view.Actor.Active ||
			view.Actor.Role != organization.RoleMember || view.Actor.TenantID != otpTenant || view.Actor.OrganizationID != org {
			t.Fatal("exact completed MFA actor did not receive its current organization", err)
		}
	}
	assertCurrent(t)
	pageRequest := request
	pageRequest.Limit = 1
	first, err := reader.ListMembers(ctx, pageRequest)
	users := []string{string(actor), string(owner)}
	sort.Strings(users)
	if err != nil || len(first.Members) != 1 || string(first.Members[0].UserID) != users[0] ||
		first.NextCursor != first.Members[0].UserID || first.Actor.UserID != actor {
		t.Fatal("first bounded native member page lost actor or cursor", err)
	}
	pageRequest.Cursor = first.NextCursor
	last, err := reader.ListMembers(ctx, pageRequest)
	if err != nil || len(last.Members) != 1 || string(last.Members[0].UserID) != users[1] || last.NextCursor != "" || last.Actor.UserID != actor {
		t.Fatal("exclusive native member cursor did not return the remaining member", err)
	}
	if !policy.get || !policy.list {
		t.Fatal("both exact organization read operations must reach the scoped policy")
	}
	assertDenied := func(t *testing.T, r organization.MFAPasswordReadRequest) {
		t.Helper()
		view, err := reader.Get(ctx, r)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
			t.Fatal("denied organization read disclosed a view", err)
		}
		r.Limit, r.Cursor = 1, ""
		view, err = reader.ListMembers(ctx, r)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
			t.Fatal("denied organization member read disclosed a page", err)
		}
	}
	for _, boundary := range []string{"tenant", "credential", "organization"} {
		t.Run(boundary+" isolation", func(t *testing.T) {
			wrong := request
			switch boundary {
			case "tenant":
				wrong.TenantID = "other-organization-mfa-tenant"
			case "credential":
				token, err := session.NewToken(32)
				if err != nil {
					t.Fatal(err)
				}
				wrong.Credential, err = session.NewCredential(session.CredentialCookie, token)
				if err != nil {
					t.Fatal(err)
				}
			case "organization":
				wrong.OrganizationID = organization.ID(ownerID)
			}
			before := policy.calls
			assertDenied(t, wrong)
			if policy.calls != before {
				t.Fatal("foreign credential or membership reached organization policy")
			}
		})
	}
	for _, boundary := range []string{"operation", "actor", "tenant", "organization"} {
		t.Run(boundary+" policy scope", func(t *testing.T) {
			original := *policy
			defer func() { *policy = original }()
			switch boundary {
			case "operation":
				policy.only = organization.ListMembers
			case "actor":
				policy.actor = owner
			case "tenant":
				policy.tenant = "other-organization-mfa-tenant"
			case "organization":
				policy.org = organization.ID(ownerID)
			}
			before := policy.calls
			view, err := reader.Get(ctx, request)
			if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) || policy.calls != before+1 {
				t.Fatal("read escaped the exact organization policy scope", err)
			}
		})
	}
	for _, fixture := range []struct{ name, withdraw, restore string }{
		{"removed member", `WITH removed AS (
UPDATE organization.memberships SET state='removed',version=version+1,authorization_version=authorization_version+1 WHERE tenant_id=$1 AND user_id=$2 RETURNING tenant_id,organization_id
) UPDATE organization.organizations o SET member_count=member_count-1,version=version+1 FROM removed r WHERE o.tenant_id=r.tenant_id AND o.organization_id=r.organization_id`, `WITH restored AS (
UPDATE organization.memberships SET state='active',version=version-1,authorization_version=authorization_version-1 WHERE tenant_id=$1 AND user_id=$2 RETURNING tenant_id,organization_id
) UPDATE organization.organizations o SET member_count=member_count+1,version=version-1 FROM restored r WHERE o.tenant_id=r.tenant_id AND o.organization_id=r.organization_id`},
		{"stale OTP enrollment", `UPDATE identity_mfa.otp_factors SET enrollment_version=enrollment_version+1 WHERE tenant_id=$1 AND user_id=$2 AND state=2`, `UPDATE identity_mfa.otp_factors SET enrollment_version=enrollment_version-1 WHERE tenant_id=$1 AND user_id=$2 AND state=2`},
		{"stale factor generation", `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, `UPDATE identity_mfa.factor_authorities SET version=version-1 WHERE tenant_id=$1 AND user_id=$2`},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			changed, err := f.pool.Raw().Exec(ctx, fixture.withdraw, otpTenant, string(actor))
			if err != nil || changed.RowsAffected() != 1 {
				t.Fatal("withdraw exact current organization or factor authority", err)
			}
			defer func() {
				restored, err := f.pool.Raw().Exec(ctx, fixture.restore, otpTenant, string(actor))
				if err != nil || restored.RowsAffected() != 1 {
					t.Error("restore disposable authority fixture", err)
				}
			}()
			before := policy.calls
			assertDenied(t, request)
			if policy.calls != before {
				t.Fatal("withdrawn member or factor authority reached organization policy")
			}
		})
		assertCurrent(t)
	}
}

func installOrganizationMFAReadFixture(t *testing.T, ctx context.Context, f liveStores, org organization.ID, actor, owner identity.UserID) {
	t.Helper()
	history, err := (organizationpg.MigrationSource{Version: 1}).Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("load native organization history", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("install exact native organization schema in the OTP-only graph", err)
	}
	seedOrganizationMFAReadFixture(t, ctx, f, org, actor, owner)
}

func seedOrganizationMFAReadFixture(t *testing.T, ctx context.Context, f liveStores, org organization.ID, actor, owner identity.UserID) {
	t.Helper()
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin disposable organization read fixture", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// This finite storage fixture does not claim public owner enrollment or
	// organization mutation: the OTP graph deliberately leaves both unselected.
	if _, err := tx.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, otpTenant, string(owner)); err != nil {
		t.Fatal("seed second active fixture user", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count) VALUES($1,$2,'completed-mfa-read','Completed MFA read fixture','active',1,2,1)`, otpTenant, string(org)); err != nil {
		t.Fatal("seed native organization read fixture", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) VALUES($1,$2,$3,'member','active',1,1),($1,$2,$4,'owner','active',1,1)`, otpTenant, string(org), string(actor), string(owner)); err != nil {
		t.Fatal("seed native member and independent owner fixture", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit disposable native organization read fixture", err)
	}
}
