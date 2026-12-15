//go:build integration

package reference_test

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-authorization/v3/acl"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferenceNativeEnforcementAdminAdmissionFromRealPasswordTOTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, enforcementAdminAdmission: true,
	}, true)
}

type referenceEnforcementAdminContextKey struct{}

func referenceEnforcementOrganizationConfiguration(t *testing.T, c reference.StoreConfiguration, origin string) *reference.OrganizationConfiguration {
	t.Helper()
	selected := c
	delivery := *c.Delivery
	delivery.Enqueue.Policies = maps.Clone(delivery.Enqueue.Policies)
	delivery.Enqueue.Custody.ProviderProfiles = maps.Clone(delivery.Enqueue.Custody.ProviderProfiles)
	delivery.Templates = slices.Clone(delivery.Templates)
	selected.Delivery = &delivery
	configureReferenceOrganization(t, &selected, origin)
	return selected.Organization
}

type referenceEnforcementAdminFixture struct {
	configuration    reference.StoreConfiguration
	owner            identity.UserID
	organization     organization.ID
	primarySessionID string
	singleFactor     session.Token
	singleCSRF       session.CSRFToken
	epoch            uint64
	proven           bool
	breakGlass       *referenceBreakGlassFixture
	activation       *referenceEnforcementActivationFixture
}

func (f *referenceEnforcementAdminFixture) createOrganization(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, cookies []*http.Cookie, csrf string) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	// The MFA graph uses the genuine native single-factor organization owner.
	// Selected required-SSO graphs already own its native migration history;
	// direct admission fixtures install only that owner's schema here.
	requiredGraph := f.activation != nil || f.breakGlass != nil && f.breakGlass.httpsIssue != nil
	if !requiredGraph {
		installReferenceEnforcementOrganization(t, ctx, stores)
	}
	port := referenceRoleBindingSource(t, stores, f.configuration)
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := port.PrepareCreate(ctx, organization.CreateRequest{
		Authentication: human.auth, CommandID: commandIDForReference(t), ID: organization.ID(id),
		Name: "Enforcement admission", Slug: "enforcement-admission", CorrelationID: "enforcement-admission",
	}, "127.0.0.1")
	if err != nil {
		t.Fatal("prepare genuine native organization owner creation", err)
	}
	created, err := port.Execute(ctx, prepared)
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.OrganizationID != organization.ID(id) {
		t.Fatal("genuine organization owner creation did not commit", err)
	}
	f.owner, f.organization = human.user, created.OrganizationID
	f.primarySessionID = human.sessionID
	f.singleFactor, err = session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("original single-factor cookie unavailable")
	}
	f.singleCSRF, err = session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal("original single-factor CSRF unavailable")
	}
	credential, err := session.NewCredential(session.CredentialCookie, f.singleFactor)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !observed.Authenticated || observed.Session.MFAAuthentication() != (session.MFAAuthentication{}) {
		t.Fatal("organization creation did not retain genuine single-factor authentication", err)
	}
	bound, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	authority, err := bound.Authority.Bindings()
	if err != nil || authority.Authorization.Version == 0 {
		t.Fatal("native owner authorization authority unavailable", err)
	}
	f.epoch = authority.Authorization.Version
	t.Run("live single-factor owner has no admission", func(t *testing.T) {
		config := f.admissionConfiguration(t, time.Now().Add(time.Minute))
		owner, err := ssopg.NewEnforcementAdminAdmissionService(stores.pool, config)
		if err != nil {
			t.Fatal("compose single-factor admission consumer", err)
		}
		denied, err := owner.Observe(ctx, ssopg.EnforcementAdminRequest{
			TenantID: identity.TenantID(otpTenant), OrganizationID: f.organization, Cookie: f.singleFactor, CSRF: f.singleCSRF,
		})
		if err == nil || denied.Actor() != "" || !denied.ValidUntil().IsZero() {
			t.Fatal("live single-factor owner returned enforcement admission", err)
		}
	})
}

func installReferenceEnforcementOrganization(t *testing.T, ctx context.Context, stores liveStores) {
	t.Helper()
	for _, source := range []migrations.Source{
		organizationpg.MigrationSource{Version: 1},
		organizationpg.CredentialAuthorityMigrationSource{Version: 2},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load native organization predecessor schema", err)
		}
		for _, step := range steps {
			if _, err := stores.pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install native organization predecessor schema", err)
			}
		}
	}
}

// The fixture owns one immutable ACL snapshot and its actual activation
// deadline. Its native actor epoch is observed before admission, not copied
// from the admission service's expected-epoch argument.
type referenceEnforcementAdminPolicy struct {
	policy authorization.Service
	epoch  uint64
	until  time.Time
}

func (p referenceEnforcementAdminPolicy) ObserveEnforcementUpdateAuthorization(ctx context.Context, dc authorization.DecisionContext, expectedEpoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	decision, err := p.policy.Decide(ctx, dc)
	if err != nil {
		return ssopg.ProviderUpdateAuthorizationEvidence{}, err
	}
	if expectedEpoch != p.epoch {
		decision.Outcome = authorization.Deny
	}
	return ssopg.ProviderUpdateAuthorizationEvidence{
		Context: dc.Clone(), Decision: decision, ActorAuthorizationVersion: p.epoch, ValidUntil: p.until,
	}, nil
}

func (f *referenceEnforcementAdminFixture) policy(t *testing.T, action authorization.Action, until time.Time) referenceEnforcementAdminPolicy {
	t.Helper()
	grants, err := acl.New([]acl.Entry{{
		ID: "reference-enforcement-owner", Tenant: authorization.TenantID(otpTenant),
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(f.owner)},
		Action:  action, ResourceType: "organization", ResourceID: authorization.ResourceID(f.organization), Effect: authorization.Allow,
	}})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := authorization.NewSnapshot(9, authorization.DenyOverrides,
		authorization.PolicyDefinition{ID: "reference-enforcement-window", ActiveUntil: until, Evaluator: grants})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authorization.NewEngine(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := authorization.NewDecisionService(engine)
	if err != nil {
		t.Fatal(err)
	}
	return referenceEnforcementAdminPolicy{policy: policy, epoch: f.epoch, until: until}
}

func (f *referenceEnforcementAdminFixture) admissionConfiguration(t *testing.T, until time.Time) ssopg.EnforcementAdminAdmissionConfig {
	t.Helper()
	native := f.configuration.Session.Native
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	return ssopg.EnforcementAdminAdmissionConfig{
		Session: sessionpg.SessionServiceConfig{Repository: native.Execution.Repository,
			Profile: f.configuration.PasswordSignin.Native.Profile, Validation: validation},
		Authorization: f.policy(t, "org:sso-enforce", until), PolicyVersion: 9,
		MaximumDuration: 4 * time.Second, MaximumTOTPAge: 5 * time.Minute, CSRFKeys: f.configuration.Session.CSRFKeys,
	}
}

func (f *referenceEnforcementAdminFixture) proveAdmission(t *testing.T, ctx context.Context, stores liveStores, authenticated session.Session, cookie session.Token, csrfWire string) {
	t.Helper()
	bindings, err := authenticated.Bindings()
	if err != nil || bindings.UserID != f.owner || f.organization == "" {
		t.Fatal("MFA session lost original native organization owner", err)
	}
	factor, err := authenticated.MFAAuthentication().Bindings()
	if err != nil || factor.Method != "totp" {
		t.Fatal("admission consumer requires real password/TOTP completion", err)
	}
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal("completed password/TOTP CSRF unavailable")
	}
	if f.breakGlass != nil {
		f.proveBreakGlassIssue(t, ctx, stores, cookie, csrf)
		f.proven = true
		return
	}
	if f.activation != nil {
		f.proveEnforcementActivation(t, ctx, stores, authenticated, cookie, csrf)
		f.proven = true
		return
	}
	var now time.Time
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal("native admission policy time unavailable", err)
	}
	until := now.Add(10 * time.Second)
	config := f.admissionConfiguration(t, until)
	owner, err := ssopg.NewEnforcementAdminAdmissionService(stores.pool, config)
	if err != nil {
		t.Fatal("compose external native enforcement admission consumer", err)
	}
	request := ssopg.EnforcementAdminRequest{TenantID: identity.TenantID(otpTenant), OrganizationID: f.organization, Cookie: cookie, CSRF: csrf}
	admission, err := owner.Observe(ctx, request)
	if err != nil || admission.Actor() != f.owner || !now.Before(admission.ValidUntil()) || admission.ValidUntil().After(until) {
		t.Fatal("genuine native owner password/TOTP admission unavailable or unbounded", err)
	}
	reject := func(t *testing.T, service *ssopg.EnforcementAdminAdmissionService, candidate ssopg.EnforcementAdminRequest) {
		t.Helper()
		denied, err := service.Observe(ctx, candidate)
		if err == nil || denied.Actor() != "" || !denied.ValidUntil().IsZero() {
			t.Fatal("denied administrator input returned admission authority", err)
		}
	}
	t.Run("wrong CSRF", func(t *testing.T) {
		candidate := request
		candidate.CSRF, err = session.NewCSRFToken()
		if err != nil {
			t.Fatal(err)
		}
		reject(t, owner, candidate)
	})
	t.Run("foreign tenant", func(t *testing.T) {
		candidate := request
		candidate.TenantID = "reference-foreign-tenant"
		reject(t, owner, candidate)
	})
	t.Run("organization without membership", func(t *testing.T) {
		id, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		candidate := request
		candidate.OrganizationID = organization.ID(id)
		reject(t, owner, candidate)
	})
	for _, tc := range []struct {
		name   string
		action authorization.Action
		until  time.Time
	}{
		{name: "generic SSO write is not enforcement authority", action: "org:sso-write", until: until},
		{name: "expired actual ACL policy", action: "org:sso-enforce", until: now.Add(-time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deniedConfig := config
			deniedConfig.Authorization = f.policy(t, tc.action, tc.until)
			denied, err := ssopg.NewEnforcementAdminAdmissionService(stores.pool, deniedConfig)
			if err != nil {
				t.Fatal("compose denied policy consumer", err)
			}
			reject(t, denied, request)
		})
	}
	f.proveWorkAdmission(t, ctx, stores, authenticated, cookie, owner, admission, csrf)
	f.proven = true
}
