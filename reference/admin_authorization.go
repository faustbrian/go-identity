package reference

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	authorizationhttp "github.com/faustbrian/go-identity/http/authorization"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// AdminAuthorizationConfiguration selects the administrative authorization
// owners and their HTTP routes: identity.admin.user-role-set and
// identity.admin.permission-check. It is the one composition point for the
// platform authorization catalog in Reference; later catalog owners extend
// this file rather than compose a second PlatformCatalog. Reference never
// seeds the catalog: until postgres.PlatformCatalogSetup has initialized it
// from deploy tooling, both routes answer unavailable (every owner call reads
// the catalog's current revision first and fails closed). Whole-server
// readiness does not wait for it, because initialization needs an existing
// active control-plane administrator, whom the serving graph creates.
//
// Coordinator must set QueryPolicy and AdmissionPolicy. Policy is the v5
// administrative decision service. GlobalAuthorityID names the deployment's
// platform catalog. KeyAuthority derives each role set's original command
// identity. SecurityLog receives the owners' denial records.
type AdminAuthorizationConfiguration struct {
	Coordinator           kernel.CoordinatorConfig
	Policy                authorization.Service
	PolicyID              string
	GlobalAuthorityID     string
	AuditRetentionVersion uint64
	KeyAuthority          [32]byte
	CatalogDuration       time.Duration
	SecurityLog           *slog.Logger
	HTTP                  *HTTPAdminAuthorizationConfiguration
}

// HTTPAdminAuthorizationConfiguration selects the routes. Role sets charge
// the shared administrative quota (AdminNamespace, AdminKey); permission
// checks charge rate.safe (SafeNamespace).
type HTTPAdminAuthorizationConfiguration struct {
	RoleSet, PermissionCheck bool
	MaximumDuration          time.Duration
	AdminNamespace           string
	AdminKey                 [32]byte
	Denied                   func(context.Context, organizationhttp.AdminRateEvent) error
	SafeNamespace            string
	Degraded                 func(context.Context, identityhttp.SafeRateEvent) error
	EmergencyMaximumKeys     int
}

// Format redacts key material.
func (AdminAuthorizationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.AdminAuthorizationConfiguration(redacted)"))
}

// MarshalJSON denies implicit key serialization.
func (AdminAuthorizationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit key serialization.
func (AdminAuthorizationConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type adminAuthorizationState struct {
	pool      *database.Pool
	domain    *kernel.Repository
	catalog   *kernel.PlatformCatalog
	config    AdminAuthorizationConfiguration
	sessions  *session.SessionService
	sessionDB sessionpg.Config
	csrf      session.CSRFKey
	cookie    session.CookiePolicy
	origin    identityhttp.Origin
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
	safe      *identityhttp.SafeRateLimiter
	owners    sync.Map // identity.TenantID -> *kernel.AdminRoleService
}

const (
	adminRoleAssignmentHistory = "identity_admin_role_assignments"
	platformCatalogHistory     = "identity_platform_catalog"
	platformRoleImpactHistory  = "identity_platform_role_impacts"
	adminRoleAssignmentVersion = 10100
	platformCatalogVersion     = 10200
	platformRoleImpactVersion  = 10300
)

func validateAdminAuthorizationSelection(c StoreConfiguration) error {
	a := c.AdminAuthorization
	if a == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_admin_authorization"}
	if a.Policy == nil || a.PolicyID == "" || a.GlobalAuthorityID == "" || a.AuditRetentionVersion == 0 || a.KeyAuthority == ([32]byte{}) || a.SecurityLog == nil ||
		a.Coordinator.QueryPolicy == nil || a.Coordinator.AdmissionPolicy == nil || a.CatalogDuration <= 0 || a.CatalogDuration > 10*time.Second {
		return invalid
	}
	h := a.HTTP
	if h == nil {
		return nil
	}
	if !h.RoleSet && !h.PermissionCheck || c.HTTPRate == nil || c.Session == nil || c.PasswordSignin == nil || c.PasswordSignin.TOTP == nil ||
		c.PasswordSignin.PreAuth == nil || c.PasswordSignin.PreAuth.Origin == "" || c.PasswordSignin.Native.Transport != password.CookieSignin ||
		h.MaximumDuration < time.Millisecond || h.MaximumDuration > 30*time.Second {
		return invalid
	}
	return nil
}

func composeAdminAuthorization(c StoreConfiguration, d ReferenceDependencies, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*adminAuthorizationState, error) {
	a := c.AdminAuthorization
	if a == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_admin_authorization"}
	if d.PostgreSQL == nil {
		return nil, invalid
	}
	domain, err := kernel.NewRepository(d.PostgreSQL, kernel.Config{MaximumDuration: a.Coordinator.MaximumDuration})
	if err != nil {
		return nil, err
	}
	catalog, err := kernel.NewPlatformCatalog(d.PostgreSQL, kernel.PlatformCatalogConfig{GlobalAuthorityID: a.GlobalAuthorityID, MaximumDuration: a.CatalogDuration})
	if err != nil {
		return nil, err
	}
	state := &adminAuthorizationState{pool: d.PostgreSQL, domain: domain, catalog: catalog, config: *a}
	h := a.HTTP
	if h == nil {
		return state, nil
	}
	if rate == nil {
		return nil, invalid
	}
	login := c.PasswordSignin.Native
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	state.sessions, err = sessionpg.NewMFAPasswordSessionService(d.PostgreSQL, sessionpg.SessionServiceConfig{Repository: login.Session, Profile: login.Profile, Validation: validation})
	if err != nil {
		return nil, err
	}
	state.sessionDB, state.csrf, state.cookie = login.Session, login.CSRFKey, login.Issuance.Cookie
	state.origin = identityhttp.Origin(c.PasswordSignin.PreAuth.Origin)
	if h.RoleSet {
		state.admin, state.ownsAdmin, err = selectReferenceAdminRate(organizationhttp.AdminRateConfig{
			Shared: rate.backend, Namespace: h.AdminNamespace, Key: h.AdminKey, Denied: h.Denied, Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
		}, candidates)
		if err != nil {
			return nil, invalid
		}
	}
	if h.PermissionCheck {
		state.safe, err = identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
			Shared: rate.backend, Namespace: h.SafeNamespace, Now: time.Now, Degraded: h.Degraded, MaximumDuration: c.HTTPRate.MaximumDuration, EmergencyMaximumKeys: h.EmergencyMaximumKeys,
		})
		if err != nil {
			state.close()
			return nil, invalid
		}
	}
	return state, nil
}

func (s *adminAuthorizationState) close() {
	if s == nil {
		return
	}
	if s.ownsAdmin {
		_ = s.admin.Close()
	}
	if s.safe != nil {
		_ = s.safe.Close()
	}
}

// service returns the tenant's native owner, built once per tenant.
func (s *adminAuthorizationState) service(tenant identity.TenantID) (*kernel.AdminRoleService, error) {
	if owner, ok := s.owners.Load(tenant); ok {
		return owner.(*kernel.AdminRoleService), nil
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	owner, err := kernel.NewAdminRoleService(s.pool, s.domain, tenant, kernel.AdminRoleServiceConfig{
		Coordinator: s.config.Coordinator, Audit: audits, Lifecycle: outbox, Policy: s.config.Policy, Catalog: s.catalog,
		PolicyID: s.config.PolicyID, AuditRetentionVersion: s.config.AuditRetentionVersion, KeyAuthority: s.config.KeyAuthority,
		Clock: clock.System{}, SecurityLog: s.config.SecurityLog,
	})
	if err != nil {
		return nil, err
	}
	actual, _ := s.owners.LoadOrStore(tenant, owner)
	return actual.(*kernel.AdminRoleService), nil
}

// AuthorizationService resolves the tenant owner for permission checks.
func (s *adminAuthorizationState) AuthorizationService(tenant identity.TenantID) (authorization.AuthorizationService, error) {
	return s.service(tenant)
}

// RoleSetOwner resolves the tenant's role set owner for HTTP. It only ever
// exposes the admission-checked entry point: HTTP never reaches the plain
// v5 AdminUserRoleSet.
func (s *adminAuthorizationState) RoleSetOwner(tenant identity.TenantID) (authorizationhttp.RoleSetOwner, error) {
	owner, err := s.service(tenant)
	if err != nil {
		return nil, err
	}
	return adminRoleSetOwner{owner: owner, tenant: tenant, sessions: s.sessions, sessionDB: s.sessionDB, csrf: s.csrf}, nil
}

// CurrentRevision reads the platform catalog's current revision.
func (s *adminAuthorizationState) CurrentRevision(ctx context.Context) (authorization.Revision, error) {
	return s.catalog.CurrentRevision(ctx)
}

// adminRoleSetOwner rechecks the route's session admission inside the role
// set's Work, as the admin session revoke owner does: the admission must be
// bound to this exact request, the stored session and synchronizer must
// still match (FOR SHARE), and the original admission must still be valid
// at database time.
type adminRoleSetOwner struct {
	owner     *kernel.AdminRoleService
	tenant    identity.TenantID
	sessions  *session.SessionService
	sessionDB sessionpg.Config
	csrf      session.CSRFKey
}

func (o adminRoleSetOwner) AdminUserRoleSetWithAdmission(ctx context.Context, r authorization.AdminUserRoleSetRequest, admission session.AdminRoleSetAdmission) (authorization.AdminUserRoleSetResult, error) {
	out, err := o.owner.AdminUserRoleSetWithAdmission(ctx, r, o.admit(admission))
	if errors.Is(err, kernel.ErrAdminRoleCatalogMoved) {
		err = fmt.Errorf("%w: %w", err, authorizationhttp.ErrCatalogRevisionMoved)
	}
	return out, err
}

// admit returns identity.ForbiddenError only for a definite refusal; a
// session store outage is returned as is, so the owner answers Unavailable.
func (o adminRoleSetOwner) admit(admission session.AdminRoleSetAdmission) func(context.Context, kernel.Work, authorization.AdminUserRoleSetRequest) error {
	return func(ctx context.Context, w kernel.Work, executed authorization.AdminUserRoleSetRequest) error {
		intent, err := authorizationhttp.RoleSetIntent(o.tenant, executed)
		if err != nil {
			return identity.ForbiddenError{}
		}
		return recheckAdminSession(ctx, w, adminSessionRecheck{Sessions: o.sessions, Store: o.sessionDB, CSRFKey: o.csrf}, admission, o.tenant, intent)
	}
}

// AdminSessionAdmission is an administrator cookie session admission bound
// to one request intent, such as session.AdminRoleSetAdmission or
// session.PlatformAdminAdmission.
type AdminSessionAdmission interface {
	Caller() session.Session
	CSRFToken() session.CSRFToken
	Actor() (identity.TenantID, identity.UserID, bool)
	Intent() [32]byte
	Validate(*session.SessionService, time.Time) error
}

// adminSessionRecheck is the session store an in-Work recheck reads.
type adminSessionRecheck struct {
	Sessions *session.SessionService
	Store    sessionpg.Config
	CSRFKey  session.CSRFKey
}

// recheckAdminSession is the in-Work half of an administrator admission, as
// the admin session revoke owner does it: the admission must belong to
// tenant and be bound to intent, the computed digest of the exact request
// the Work executes; the stored session and CSRF synchronizer must still
// match (FOR SHARE, released with the Work); and the original admission must
// still be valid at database time. A definite refusal is
// identity.ForbiddenError; a session store outage is returned as is. It takes
// no other locks and must run before the owner's own row locks.
func recheckAdminSession(ctx context.Context, w kernel.Work, store adminSessionRecheck, admission AdminSessionAdmission, tenant identity.TenantID, intent [32]byte) error {
	if admitted, _, ok := admission.Actor(); !ok || admitted != tenant || intent == ([32]byte{}) || admission.Intent() != intent {
		return identity.ForbiddenError{}
	}
	if err := sessionpg.RequireCSRF(ctx, w, store.Store, admission.Caller(), admission.CSRFToken(), store.CSRFKey); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if admission.Validate(store.Sessions, now) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (s *Server) adminAuthorizationFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	native := s.state.features.adminAuthorization
	if native == nil || native.config.HTTP == nil {
		return nil, nil
	}
	h := native.config.HTTP
	config := authorizationhttp.Config{
		Network: network, Sessions: native.sessions, Cookie: native.cookie, Now: time.Now, MaximumDuration: h.MaximumDuration,
		PermissionCheck: h.PermissionCheck, RoleSet: h.RoleSet,
	}
	if h.PermissionCheck {
		config.Owners, config.Revisions, config.SafeRate = native, native, native.safe
	}
	if h.RoleSet {
		config.RoleSetOwners, config.AdminRate, config.CSRFKey, config.TrustedOrigins = native, native.admin, native.csrf, []identityhttp.Origin{native.origin}
	}
	feature, err := authorizationhttp.NewFeature(config)
	if err != nil {
		return nil, err
	}
	// Join each request to graph custody so shutdown cancels and drains it.
	ops := feature.Operations()
	for i := range ops {
		ops[i].Handler = s.guardSessionLifetime(ops[i].Handler)
	}
	guarded, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "authorization", Operations: ops})
	if err != nil {
		return nil, err
	}
	return &guarded, nil
}

func (s StoreSet) adminAuthorizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.adminAuthorization == nil {
		return catalog, nil
	}
	if ctx == nil || len(catalog) == 0 {
		return nil, identity.InvalidInputError{Field: "reference_admin_authorization_migrations"}
	}
	// One chain: role assignments, then the platform catalog, then the role
	// impact history, which requires both.
	assignments := kernel.AdminRoleAssignmentMigrationSource{Base: fixedMigrationSource(catalog[0].history), Version: adminRoleAssignmentVersion}
	platform := kernel.PlatformCatalogMigrationSource{Base: assignments, Version: platformCatalogVersion}
	history, err := (kernel.PlatformRoleImpactMigrationSource{Base: platform, Version: platformRoleImpactVersion}).Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) < 3 {
		return nil, identity.InvalidInputError{Field: "reference_admin_authorization_migrations"}
	}
	steps := history[len(history)-3:]
	for i, item := range []struct {
		namespace string
		guard     migrationGuard
	}{
		{adminRoleAssignmentHistory, migrationGuard{version: adminRoleAssignmentVersion, schema: "identity", tables: []string{"user_role_assignments", "user_role_assignment_updates"}}},
		{platformCatalogHistory, migrationGuard{version: platformCatalogVersion, schema: "identity", tables: []string{"platform_authorities", "platform_roles"}}},
		{platformRoleImpactHistory, migrationGuard{version: platformRoleImpactVersion, schema: "identity", tables: []string{"platform_role_impacts"}}},
	} {
		step := steps[i]
		if step.Version() != item.guard.version {
			return nil, identity.InvalidInputError{Field: "reference_admin_authorization_migrations"}
		}
		catalog = append(catalog, migrationHistory{namespace: item.namespace, history: []migrations.Migration{step}, owners: map[migrations.Version]ModuleID{step.Version(): "identity/postgres"}, guards: []migrationGuard{item.guard}})
	}
	return catalog, nil
}
