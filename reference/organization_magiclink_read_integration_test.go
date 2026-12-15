//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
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

func TestReferencePostgresOrganizationMagicLinkRead(t *testing.T) {
	fixture := &referenceOrganizationMagicLinkReadFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organizationMagicLinkRead: fixture,
	}, false, true)
	if !fixture.proved || !fixture.checkedAfterLogout {
		t.Fatal("organization consumer did not use the genuine magic-link session before and after logout")
	}
}

type referenceOrganizationMagicLinkReadFixture struct {
	proved, checkedAfterLogout bool
}

type organizationMagicLinkReadPolicy struct {
	tenant              identity.TenantID
	actor               identity.UserID
	org                 organization.ID
	organizationVersion uint64
	calls               int
	get, list, selfList bool
}

func (p *organizationMagicLinkReadPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	p.calls++
	action := organization.Operation(c.Request.Action)
	version, _ := c.Request.Resource.Attributes["organization.policy-version"].String()
	allowed := c.PolicyRevision == 9 && c.CorrelationID == "organization-magic-link-read" &&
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

// The retained journey delivers and consumes the actual email grant, supplies
// the original cookie and performs its existing logout. Only the organization,
// membership and independent owner use the shared storage fixture; no session,
// capability or authenticating identifier is inserted by this consumer.
func (f *referenceOrganizationMagicLinkReadFixture) prove(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, cookies []*http.Cookie, sessionID string) func() {
	t.Helper()
	c := stores.config
	if f.proved || c.Session == nil || c.MagicLink == nil || c.MagicLink.Consume == nil || c.MagicLink.TOTP != nil ||
		len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || sessionID == "" {
		t.Fatal("organization reads require the original native single-factor magic-link cookie")
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	read := session.GetRequest{TenantID: otpTenant, Credential: credential}
	original, err := sessions.Get(ctx, read)
	if err != nil || !original.Authenticated || original.ValidateAt(c.Session.Native.Execution.Clock.Now()) != nil {
		t.Fatal("organization witness did not receive the genuine active magic-link session", err)
	}
	spec, err := original.Session.Bindings()
	if err != nil || spec.SessionID != sessionID || spec.Authentication.Kind != session.AuthenticationMagicLink {
		t.Fatal("organization witness did not retain the exact issued magic-link session", err)
	}
	if _, err := original.Session.MagicLinkAuthentication().Bindings(); err != nil {
		t.Fatal("organization witness lost original email-grant provenance", err)
	}
	actor := spec.UserID
	orgID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	ownerID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	org, owner := organization.ID(orgID), identity.UserID(ownerID)
	installOrganizationMFAReadFixture(t, ctx, stores, org, actor, owner)
	authorityScope, err := organizationpg.OrganizationAuthorityScope(otpTenant, org, actor)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := stores.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = initial.Rollback(ctx) }()
	if _, err := authority.InitializeAuthority(ctx, initial, authorityScope, time.Second); err != nil {
		t.Fatal("initialize fixture magic-link membership's native scoped epoch", err)
	}
	if err := initial.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	native := c.Session.Native
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	policy := &organizationMagicLinkReadPolicy{tenant: otpTenant, actor: actor, org: org, organizationVersion: 1}
	reader, err := organizationpg.NewMagicLinkReader(stores.pool, organizationpg.MagicLinkReaderConfig{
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
		Session: sessionpg.MagicLinkSessionServiceConfig{
			Repository: native.Execution.Repository, Validation: validation,
			Profile: sessionpg.MagicLinkAdmissionConfig{
				GlobalAuthorityID: c.MagicLink.Request.GlobalAuthorityID,
				PolicyNamespace:   c.MagicLink.Consume.PolicyNamespace, Audience: c.MagicLink.Request.Issuer.Audience,
			},
		},
		Authorization: policy,
	})
	if err != nil {
		t.Fatal("compose genuine PostgreSQL organization magic-link reader", err)
	}
	request := organization.MagicLinkReadRequest{
		TenantID: otpTenant, Credential: credential, OrganizationID: org,
		CorrelationID: "organization-magic-link-read",
	}
	selfList := organization.MagicLinkListOrganizationsRequest{
		TenantID: otpTenant, Credential: credential, Limit: 1,
		CorrelationID: "organization-magic-link-read",
	}
	current, err := reader.Get(ctx, request)
	if err != nil || current.Organization.ID != org || current.Organization.TenantID != otpTenant || !current.Organization.Active ||
		current.Organization.Version != 1 || current.OwnerCount != 1 || current.Actor.UserID != actor || !current.Actor.Active ||
		current.Actor.Role != organization.RoleMember || current.Actor.TenantID != otpTenant || current.Actor.OrganizationID != org ||
		current.Actor.Version != 1 || current.Actor.AuthorizationVersion != 1 {
		t.Fatal("genuine magic-link cookie did not receive the current organization and membership", err)
	}
	organizations, err := reader.ListOrganizations(ctx, selfList)
	if err != nil || !reflect.DeepEqual(organizations.Organizations, []organization.Organization{current.Organization}) || organizations.NextCursor != "" {
		t.Fatal("genuine magic-link cookie did not list only its current fixture organization", err)
	}
	users := []string{string(actor), string(owner)}
	sort.Strings(users)
	listing := request
	listing.Limit = 1
	for index, user := range users {
		page, err := reader.ListMembers(ctx, listing)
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
			t.Fatal("bounded magic-link member page lost current state or exclusive cursor", err)
		}
		listing.Cursor = page.NextCursor
	}
	if !policy.get || !policy.list || !policy.selfList {
		t.Fatal("all magic-link organization reads must reach their exact scoped policy")
	}
	f.proved = true
	return func() {
		if got, err := sessions.Get(ctx, read); err != nil || got.Authenticated {
			t.Fatal("original magic-link session remained authenticated after real logout", err)
		}
		before := policy.calls
		view, err := reader.Get(ctx, request)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
			t.Fatal("logged-out magic-link cookie disclosed an organization", err)
		}
		listing.Cursor = ""
		view, err = reader.ListMembers(ctx, listing)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
			t.Fatal("logged-out magic-link cookie disclosed organization members", err)
		}
		page, err := reader.ListOrganizations(ctx, selfList)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(page, organization.ListOrganizationsResult{}) || policy.calls != before {
			t.Fatal("logged-out magic-link cookie disclosed an organization page or reached policy", err)
		}
		f.checkedAfterLogout = true
	}
}
