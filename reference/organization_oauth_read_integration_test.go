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
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestReferencePostgresOrganizationOAuthRead(t *testing.T) {
	called := false
	proof := func(ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, credential session.Credential, actor identity.UserID) {
		called = true
		proveOrganizationOAuthRead(t, ctx, c, d, credential, actor)
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline:   true,
		socialOIDC:         true,
		socialOIDCLinkOnly: true,
		socialDiscord: &referenceSocialDiscordFixture{
			signinSubject: referenceDiscordLinkedSubject, organizationRead: proof,
		},
	}, true)
	if !called {
		t.Fatal("organization consumer never received the genuine linked social OAuth cookie")
	}
}

type organizationOAuthReadPolicy struct {
	tenant              identity.TenantID
	actor               identity.UserID
	org                 organization.ID
	organizationVersion uint64
	only                organization.Operation
	calls               int
	get, list, selfList bool
}

func (p *organizationOAuthReadPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	p.calls++
	action := organization.Operation(c.Request.Action)
	version, _ := c.Request.Resource.Attributes["organization.policy-version"].String()
	allowed := c.PolicyRevision == 9 && c.CorrelationID == "organization-oauth-read" &&
		c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Subject.ID == authorization.SubjectID(p.actor) &&
		c.Request.Tenant == authorization.TenantID(p.tenant) && c.Request.Resource.Type == "organization" &&
		c.Request.Resource.ID == authorization.ResourceID(p.org) && version == strconv.FormatUint(p.organizationVersion, 10) &&
		(action == organization.Get || action == organization.ListMembers || action == organization.ListOrganizations) && (p.only == "" || p.only == action)
	if !allowed {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	p.get = p.get || action == organization.Get
	p.list = p.list || action == organization.ListMembers
	p.selfList = p.selfList || action == organization.ListOrganizations
	return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
}

func proveOrganizationOAuthRead(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, credential session.Credential, actor identity.UserID) {
	t.Helper()
	if c.SocialOAuth == nil || c.Session == nil || c.PasswordSignin == nil || c.OTP == nil || d.PostgreSQL == nil ||
		credential.Kind() != session.CredentialCookie || actor == "" {
		t.Fatal("organization OAuth read requires the current native social-cookie graph")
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
	// The independent synthetic owner exists only for the membership foreign
	// key and last-owner invariant. It never authenticates or receives a session.
	installOrganizationMFAReadFixture(t, ctx, liveStores{pool: d.PostgreSQL, config: c}, org, actor, owner)
	authorityScope, err := organizationpg.OrganizationAuthorityScope(otpTenant, org, actor)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := d.PostgreSQL.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = initial.Rollback(ctx) }()
	if _, err := authority.InitializeAuthority(ctx, initial, authorityScope, time.Second); err != nil {
		t.Fatal("initialize fixture OAuth membership's native scoped epoch", err)
	}
	if err := initial.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	native := c.Session.Native
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	profile := sessionpg.IdentifierAdmissionConfig{
		GlobalAuthorityID: c.OTP.Store.GlobalAuthorityID, PolicyNamespace: c.PasswordSignin.Native.Profile.PolicyNamespace,
		Audience: c.PasswordSignin.Native.Profile.Audience, AuthenticationMethod: "oauth",
		CredentialKind: identity.CredentialProvider, CredentialOwner: "identity/oauth",
	}
	policy := &organizationOAuthReadPolicy{tenant: otpTenant, actor: actor, org: org, organizationVersion: 1}
	reader, err := organizationpg.NewOAuthReader(d.PostgreSQL, organizationpg.OAuthReaderConfig{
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
			Repository: native.Execution.Repository, Profile: profile, Validation: validation,
		},
		Authorization: policy,
	})
	if err != nil {
		t.Fatal("compose genuine PostgreSQL organization OAuth reader", err)
	}
	request := organization.OAuthReadRequest{
		TenantID: otpTenant, Credential: credential, OrganizationID: org,
		CorrelationID: "organization-oauth-read",
	}
	selfListRequest := organization.OAuthListOrganizationsRequest{
		TenantID: otpTenant, Credential: credential, Limit: 1,
		CorrelationID: "organization-oauth-read",
	}
	assertCurrent := func(organizationVersion, memberVersion uint64) {
		t.Helper()
		view, err := reader.Get(ctx, request)
		if err != nil || view.Organization.ID != org || view.Organization.TenantID != otpTenant || !view.Organization.Active ||
			view.Organization.Version != organizationVersion || view.OwnerCount != 1 || view.Actor.UserID != actor || !view.Actor.Active ||
			view.Actor.Role != organization.RoleMember || view.Actor.TenantID != otpTenant || view.Actor.OrganizationID != org ||
			view.Actor.Version != memberVersion || view.Actor.AuthorizationVersion != memberVersion {
			t.Fatal("genuine OAuth cookie did not receive the current organization and membership", err)
		}
		organizations, err := reader.ListOrganizations(ctx, selfListRequest)
		if err != nil || !reflect.DeepEqual(organizations.Organizations, []organization.Organization{view.Organization}) || organizations.NextCursor != "" {
			t.Fatal("genuine OAuth cookie did not list only its current fixture organization", err)
		}
		users := []string{string(actor), string(owner)}
		sort.Strings(users)
		pageRequest := request
		pageRequest.Limit = 1
		for index, user := range users {
			page, err := reader.ListMembers(ctx, pageRequest)
			role, version := organization.RoleMember, memberVersion
			if identity.UserID(user) == owner {
				role, version = organization.RoleOwner, 1
			}
			expected := []organization.Member{{
				UserID: identity.UserID(user), TenantID: otpTenant, OrganizationID: org,
				Role: role, Active: true, Version: version, AuthorizationVersion: version,
			}}
			next := identity.UserID("")
			if index == 0 {
				next = identity.UserID(user)
			}
			if err != nil || !reflect.DeepEqual(page.Members, expected) || page.NextCursor != next ||
				page.Actor != view.Actor || page.Organization != view.Organization || page.OwnerCount != 1 {
				t.Fatal("bounded OAuth member page lost current state or exclusive cursor", err)
			}
			pageRequest.Cursor = page.NextCursor
		}
	}
	assertCurrent(1, 1)
	if !policy.get || !policy.list || !policy.selfList {
		t.Fatal("all OAuth organization reads must reach their exact scoped policy")
	}
	assertDenied := func(t *testing.T, r organization.OAuthReadRequest) {
		t.Helper()
		view, err := reader.Get(ctx, r)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
			t.Fatal("denied OAuth organization read disclosed a view", err)
		}
		r.Limit, r.Cursor = 1, ""
		view, err = reader.ListMembers(ctx, r)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
			t.Fatal("denied OAuth organization member read disclosed a page", err)
		}
	}
	for _, boundary := range []string{"tenant", "organization"} {
		t.Run(boundary+" isolation", func(t *testing.T) {
			wrong := request
			if boundary == "tenant" {
				wrong.TenantID = "other-organization-oauth-tenant"
			} else {
				wrong.OrganizationID = organization.ID(ownerID)
			}
			before := policy.calls
			assertDenied(t, wrong)
			if boundary == "tenant" {
				listing := selfListRequest
				listing.TenantID = wrong.TenantID
				page, err := reader.ListOrganizations(ctx, listing)
				if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(page, organization.ListOrganizationsResult{}) {
					t.Fatal("foreign tenant OAuth self-list disclosed an organization page", err)
				}
			}
			if policy.calls != before {
				t.Fatal("foreign tenant or organization membership reached OAuth read policy")
			}
		})
	}
	for _, allowed := range []organization.Operation{organization.Get, organization.ListMembers, organization.ListOrganizations} {
		t.Run(string(allowed)+" policy", func(t *testing.T) {
			policy.only = allowed
			defer func() { policy.only = "" }()
			before := policy.calls
			view, err := reader.Get(ctx, request)
			if allowed == organization.Get {
				if err != nil || view.Actor.UserID != actor {
					t.Fatal("Get-specific OAuth policy denied its admitted operation", err)
				}
			} else if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
				t.Fatal("another OAuth operation's policy authorized Get", err)
			}
			listing := request
			listing.Limit = 1
			view, err = reader.ListMembers(ctx, listing)
			if allowed == organization.ListMembers {
				if err != nil || len(view.Members) != 1 || view.Actor.UserID != actor {
					t.Fatal("ListMembers-specific OAuth policy denied its admitted operation", err)
				}
			} else if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
				t.Fatal("another OAuth operation's policy authorized ListMembers", err)
			}
			page, err := reader.ListOrganizations(ctx, selfListRequest)
			if allowed == organization.ListOrganizations {
				if err != nil || len(page.Organizations) != 1 || page.Organizations[0].ID != org || page.NextCursor != "" {
					t.Fatal("ListOrganizations-specific OAuth policy denied its admitted operation", err)
				}
			} else if err != nil || len(page.Organizations) != 0 || page.NextCursor != "" {
				t.Fatal("another OAuth operation's policy disclosed a self-list organization", err)
			}
			listDecisions := 1
			if allowed == organization.ListOrganizations {
				listDecisions = 2
			}
			if policy.calls != before+2+listDecisions {
				t.Fatal("each OAuth organization operation must obtain a fresh policy decision")
			}
		})
	}
	removeOrganizationMFASelfListMember(t, ctx, liveStores{pool: d.PostgreSQL, config: c}, org, actor)
	before := policy.calls
	assertDenied(t, request)
	page, err := reader.ListOrganizations(ctx, selfListRequest)
	if err != nil || len(page.Organizations) != 0 || page.NextCursor != "" {
		t.Fatal("removed OAuth membership disclosed a self-list organization", err)
	}
	if policy.calls != before {
		t.Fatal("removed OAuth actor membership reached organization policy")
	}
	restoration, err := d.PostgreSQL.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restoration.Rollback(ctx) }()
	restored, err := restoration.Exec(ctx, `WITH restored AS (
UPDATE organization.memberships SET state='active',version=version+1,authorization_version=authorization_version+1
WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='removed' RETURNING tenant_id,organization_id
) UPDATE organization.organizations o SET member_count=member_count+1,version=version+1
FROM restored r WHERE o.tenant_id=r.tenant_id AND o.organization_id=r.organization_id`, otpTenant, string(org), string(actor))
	if err != nil || restored.RowsAffected() != 1 {
		t.Fatal("restore synthetic current OAuth actor membership", err)
	}
	if _, err := authority.AdvanceAuthority(ctx, restoration, authorityScope, 2, time.Second); err != nil {
		t.Fatal("restore fixture OAuth membership's current scoped epoch", err)
	}
	if err := restoration.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	policy.organizationVersion = 3
	assertCurrent(3, 3)
}
