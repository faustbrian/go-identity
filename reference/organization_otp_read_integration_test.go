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

func TestReferencePostgresOrganizationOTPRead(t *testing.T) {
	fixture := &referenceOrganizationOTPReadFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phoneOTP: "browser", organizationOTPRead: fixture,
	}, true)
	if !fixture.proved || !fixture.checkedAfterLogout {
		t.Fatal("organization consumer did not use the genuine phone OTP session before and after logout")
	}
}

type referenceOrganizationOTPReadFixture struct {
	proved, checkedAfterLogout bool
}

type organizationOTPReadPolicy struct {
	tenant              identity.TenantID
	actor               identity.UserID
	org                 organization.ID
	organizationVersion uint64
	calls               int
	get, list, selfList bool
}

func (p *organizationOTPReadPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	p.calls++
	action := organization.Operation(c.Request.Action)
	version, _ := c.Request.Resource.Attributes["organization.policy-version"].String()
	allowed := c.PolicyRevision == 9 && c.CorrelationID == "organization-otp-read" &&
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

// The existing browser journey supplies real registration, verified phone
// enrollment, delivered-code signin and original cookie/synchronizer custody.
// Only the organization and its independent owner use the retained storage
// fixture; this test does not claim organization creation or mutation support.
func (f *referenceOrganizationOTPReadFixture) prove(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, cookies []*http.Cookie, proof string, actor identity.UserID) {
	t.Helper()
	c := stores.config
	if f.proved || c.Session == nil || c.OTP == nil || c.OTP.Signin == nil || c.PhoneOTPSignin == nil ||
		len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("organization OTP reads require the original native phone OTP cookie profile")
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.ParseCSRFToken(proof)
	if err != nil {
		t.Fatal("OTP signin did not retain the original synchronizer", err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	read := session.GetRequest{TenantID: otpTenant, Credential: credential}
	original, err := sessions.Get(ctx, read)
	if err != nil || !original.Authenticated || original.ValidateAt(c.Session.Native.Execution.Clock.Now()) != nil {
		t.Fatal("organization witness did not receive the genuine active OTP session", err)
	}
	spec, err := original.Session.Bindings()
	if err != nil || spec.UserID != actor || spec.Authentication.Kind != session.AuthenticationOTP {
		t.Fatal("organization witness did not retain the original OTP actor", err)
	}
	metadata, err := original.Session.OTPAuthentication().Bindings()
	if err != nil || metadata.IdentifierKind != identity.IdentifierPhone {
		t.Fatal("organization witness did not consume genuine phone OTP provenance", err)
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
		t.Fatal("initialize fixture OTP membership's native scoped epoch", err)
	}
	if err := initial.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	native := c.Session.Native
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	policy := &organizationOTPReadPolicy{tenant: otpTenant, actor: actor, org: org, organizationVersion: 1}
	reader, err := organizationpg.NewOTPReader(stores.pool, organizationpg.OTPReaderConfig{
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
		Session: sessionpg.OTPSessionServiceConfig{
			Repository: native.Execution.Repository, Profile: c.OTP.Signin.Profile, Validation: validation,
		},
		Authorization: policy,
	})
	if err != nil {
		t.Fatal("compose genuine PostgreSQL organization OTP reader", err)
	}
	request := organization.OTPReadRequest{
		TenantID: otpTenant, Credential: credential, OrganizationID: org,
		CorrelationID: "organization-otp-read",
	}
	selfList := organization.OTPListOrganizationsRequest{
		TenantID: otpTenant, Credential: credential, Limit: 1,
		CorrelationID: "organization-otp-read",
	}
	current, err := reader.Get(ctx, request)
	if err != nil || current.Organization.ID != org || current.Organization.TenantID != otpTenant || !current.Organization.Active ||
		current.Organization.Version != 1 || current.OwnerCount != 1 || current.Actor.UserID != actor || !current.Actor.Active ||
		current.Actor.Role != organization.RoleMember || current.Actor.TenantID != otpTenant || current.Actor.OrganizationID != org ||
		current.Actor.Version != 1 || current.Actor.AuthorizationVersion != 1 {
		t.Fatal("genuine OTP cookie did not receive the current organization and membership", err)
	}
	organizations, err := reader.ListOrganizations(ctx, selfList)
	if err != nil || !reflect.DeepEqual(organizations.Organizations, []organization.Organization{current.Organization}) || organizations.NextCursor != "" {
		t.Fatal("genuine OTP cookie did not list only its current fixture organization", err)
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
			t.Fatal("bounded OTP member page lost current state or exclusive cursor", err)
		}
		listing.Cursor = page.NextCursor
	}
	if !policy.get || !policy.list || !policy.selfList {
		t.Fatal("all OTP organization reads must reach their exact scoped policy")
	}
	f.proved = true

	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	signedOut, err := sessions.SignOut(ctx, session.SignOutRequest{
		TenantID: otpTenant, CommandID: command, CorrelationID: "organization-otp-read",
		Transport: session.CredentialCookie, Credential: credential,
	}, csrf)
	if err != nil || !signedOut.SignedOut || !signedOut.ClearCookie || signedOut.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual original OTP session logout did not commit", err)
	}
	if got, err := sessions.Get(ctx, read); err != nil || got.Authenticated {
		t.Fatal("original OTP session remained authenticated after native logout", err)
	}
	before := policy.calls
	view, err := reader.Get(ctx, request)
	if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
		t.Fatal("logged-out OTP cookie disclosed an organization", err)
	}
	listing.Cursor = ""
	view, err = reader.ListMembers(ctx, listing)
	if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
		t.Fatal("logged-out OTP cookie disclosed organization members", err)
	}
	page, err := reader.ListOrganizations(ctx, selfList)
	if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(page, organization.ListOrganizationsResult{}) || policy.calls != before {
		t.Fatal("logged-out OTP cookie disclosed an organization page or reached policy", err)
	}
	f.checkedAfterLogout = true
}
