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
	passkeypg "github.com/faustbrian/go-passkey/postgres"
)

func TestReferencePostgresOrganizationPasskeyRead(t *testing.T) {
	called, checkedAfterLogout := false, false
	proof := func(ctx context.Context, f liveStores, c reference.StoreConfiguration, credential session.Credential, user identity.UserID) func() {
		called = true
		afterLogout := proveOrganizationPasskeyRead(t, ctx, f, c, credential, user)
		return func() {
			checkedAfterLogout = true
			afterLogout()
		}
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline:        true,
		passkey:                 true,
		organizationPasskeyRead: proof,
	}, true)
	if !called || !checkedAfterLogout {
		t.Fatal("organization consumer did not receive the genuine passkey cookie before and after native logout")
	}
}

type organizationPasskeyReadPolicy struct {
	tenant              identity.TenantID
	actor               identity.UserID
	org                 organization.ID
	organizationVersion uint64
	calls               int
	get, list, selfList bool
}

func (p *organizationPasskeyReadPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	p.calls++
	action := organization.Operation(c.Request.Action)
	version, _ := c.Request.Resource.Attributes["organization.policy-version"].String()
	allowed := c.PolicyRevision == 9 && c.CorrelationID == "organization-passkey-read" &&
		c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Subject.ID == authorization.SubjectID(p.actor) &&
		c.Request.Tenant == authorization.TenantID(p.tenant) && c.Request.Resource.Type == "organization" &&
		c.Request.Resource.ID == authorization.ResourceID(p.org) && version == strconv.FormatUint(p.organizationVersion, 10) &&
		(action == organization.Get || action == organization.ListMembers || action == organization.ListOrganizations)
	if !allowed {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	p.get = p.get || action == organization.Get
	p.list = p.list || action == organization.ListMembers
	p.selfList = p.selfList || action == organization.ListOrganizations
	return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
}

func proveOrganizationPasskeyRead(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, credential session.Credential, actor identity.UserID) func() {
	t.Helper()
	if c.Passkey == nil || c.Passkey.TOTP != nil || c.Passkey.Protocol.TenantID != otpTenant || c.Session == nil || credential.Kind() != session.CredentialCookie {
		t.Fatal("organization passkey read requires the current passkey-only cookie profile")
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
	// Only the organization fixture is synthetic. Authentication, credential
	// mapping, RP authority and logout remain owned by the real passkey graph.
	installOrganizationMFAReadFixture(t, ctx, f, org, actor, owner)
	authorityScope, err := organizationpg.OrganizationAuthorityScope(otpTenant, org, actor)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = initial.Rollback(ctx) }()
	if _, err := authority.InitializeAuthority(ctx, initial, authorityScope, time.Second); err != nil {
		t.Fatal("initialize fixture passkey membership's native scoped epoch", err)
	}
	if err := initial.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	native := c.Session.Native
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	passkeys := c.Passkey
	passkeyAuthority, err := passkeypg.NewSessionAuthority(f.pool, passkeypg.SessionAuthorityConfig{
		TenantID: passkeys.Protocol.TenantID, RPNamespace: passkeys.RPNamespace,
		RPID: passkeys.Protocol.RelyingParty.ID, MaximumDuration: passkeys.Protocol.MaximumDuration,
	})
	if err != nil {
		t.Fatal("compose genuine current passkey authority", err)
	}
	profile := native.Execution.Profile
	policy := &organizationPasskeyReadPolicy{tenant: passkeys.Protocol.TenantID, actor: actor, org: org, organizationVersion: 1}
	reader, err := organizationpg.NewPasskeyReader(f.pool, organizationpg.PasskeyReaderConfig{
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
		Session: sessionpg.PasskeySessionServiceConfig{
			Repository: native.Execution.Repository, Validation: validation, Authority: passkeyAuthority,
			Profile: sessionpg.PasskeyAdmissionConfig{
				GlobalAuthorityID: profile.GlobalAuthorityID, PolicyNamespace: profile.PolicyNamespace,
				Audience: profile.Audience, RPNamespace: passkeys.RPNamespace,
			},
		},
		Authorization: policy,
	})
	if err != nil {
		t.Fatal("compose genuine PostgreSQL organization passkey reader", err)
	}
	request := organization.PasskeyReadRequest{
		TenantID: passkeys.Protocol.TenantID, Credential: credential, OrganizationID: org,
		CorrelationID: "organization-passkey-read",
	}
	selfListRequest := organization.PasskeyListOrganizationsRequest{
		TenantID: passkeys.Protocol.TenantID, Credential: credential, Limit: 1,
		CorrelationID: "organization-passkey-read",
	}
	assertCurrent := func(organizationVersion, memberVersion uint64) organization.View {
		t.Helper()
		view, err := reader.Get(ctx, request)
		if err != nil || view.Organization.ID != org || view.Organization.TenantID != otpTenant || !view.Organization.Active ||
			view.Organization.Version != organizationVersion || view.OwnerCount != 1 || view.Actor.UserID != actor || !view.Actor.Active ||
			view.Actor.Role != organization.RoleMember || view.Actor.TenantID != otpTenant || view.Actor.OrganizationID != org ||
			view.Actor.Version != memberVersion || view.Actor.AuthorizationVersion != memberVersion {
			t.Fatal("genuine passkey cookie did not receive the current organization and membership", err)
		}
		page, err := reader.ListOrganizations(ctx, selfListRequest)
		if err != nil || !reflect.DeepEqual(page.Organizations, []organization.Organization{view.Organization}) || page.NextCursor != "" {
			t.Fatal("genuine passkey cookie did not list only its current fixture organization", err)
		}
		return view
	}
	current := assertCurrent(1, 1)
	users := []string{string(actor), string(owner)}
	sort.Strings(users)
	pageRequest := request
	pageRequest.Limit = 1
	for index, user := range users {
		page, err := reader.ListMembers(ctx, pageRequest)
		role := organization.RoleMember
		if identity.UserID(user) == owner {
			role = organization.RoleOwner
		}
		expected := []organization.Member{{
			UserID: identity.UserID(user), TenantID: otpTenant, OrganizationID: org,
			Role: role, Active: true, Version: 1, AuthorizationVersion: 1,
		}}
		next := identity.UserID("")
		if index == 0 {
			next = identity.UserID(user)
		}
		if err != nil || !reflect.DeepEqual(page.Members, expected) || page.NextCursor != next ||
			page.Actor != current.Actor || page.Organization != current.Organization || page.OwnerCount != 1 {
			t.Fatal("bounded passkey member page lost current state or exclusive cursor", err)
		}
		pageRequest.Cursor = page.NextCursor
	}
	if !policy.get || !policy.list || !policy.selfList {
		t.Fatal("all passkey organization reads must reach their exact scoped policy")
	}
	assertDenied := func() {
		t.Helper()
		before := policy.calls
		view, err := reader.Get(ctx, request)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
			t.Fatal("withdrawn passkey authority disclosed an organization", err)
		}
		listing := request
		listing.Limit = 1
		view, err = reader.ListMembers(ctx, listing)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
			t.Fatal("withdrawn passkey authority disclosed organization members", err)
		}
		if policy.calls != before {
			t.Fatal("withdrawn session or membership reached organization policy")
		}
	}
	removeOrganizationMFASelfListMember(t, ctx, f, org, actor)
	assertDenied()
	before := policy.calls
	page, err := reader.ListOrganizations(ctx, selfListRequest)
	if err != nil || len(page.Organizations) != 0 || page.NextCursor != "" || policy.calls != before {
		t.Fatal("removed passkey membership disclosed an organization or reached list policy", err)
	}
	restoration, err := f.pool.Raw().Begin(ctx)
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
		t.Fatal("restore synthetic current membership", err)
	}
	if _, err := authority.AdvanceAuthority(ctx, restoration, authorityScope, 2, time.Second); err != nil {
		t.Fatal("restore fixture passkey membership's current scoped epoch", err)
	}
	if err := restoration.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	policy.organizationVersion = 3
	assertCurrent(3, 3)
	return func() {
		assertDenied()
		before := policy.calls
		page, err := reader.ListOrganizations(ctx, selfListRequest)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(page, organization.ListOrganizationsResult{}) || policy.calls != before {
			t.Fatal("logged-out passkey cookie disclosed an organization or reached list policy", err)
		}
	}
}
