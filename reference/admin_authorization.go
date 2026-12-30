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
// owners and their HTTP routes: identity.admin.user-role-set,
// identity.admin.permission-check and, with HTTP.Platform, the platform
// catalog's permission statement and role create, update and delete routes
// on the control-plane tenant. It is the one composition point for the
// platform authorization catalog in Reference; later catalog owners extend
// this file rather than compose a second PlatformCatalog. Reference never
// seeds the catalog: until postgres.PlatformCatalogSetup has initialized it
// from deploy tooling, both routes answer unavailable (every owner call reads
// the catalog's current revision first and fails closed). Whole-server
// readiness does not wait for it, because initialization needs an existing
// active control-plane administrator, whom the serving graph creates. Deploy
// tooling runs PlatformCatalogSetup.UpgradeBuiltins on every release, after
// InitializeCatalog: a release that adds or changes a built-in action, such
// as identity.admin.user-delete, reaches an already seeded catalog only
// through it.
//
// Coordinator must set QueryPolicy and AdmissionPolicy; they decide who may
// read a role set command's receipt. A policy that allows
// identity.admin.user-role-set on identity.user for every user is safe only
// because the kernel binds each receipt observation to the command's own
// actor, tenant and target record (observation scope): an administrator reads
// only the receipts of commands it issued. Policy is the v5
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
	// ControlPlaneTenantID is the tenant whose administrators run the
	// platform catalog routes; required when HTTP.Platform is set.
	ControlPlaneTenantID identity.TenantID
	// UserDelete selects the native identity.admin.user-delete owner.
	UserDelete *AdminUserDeleteConfiguration
	HTTP       *HTTPAdminAuthorizationConfiguration
}

// HTTPAdminAuthorizationConfiguration selects the routes. Role sets charge
// the shared administrative quota (AdminNamespace, AdminKey); permission
// checks charge rate.safe (SafeNamespace).
//
// Platform selects the platform catalog routes on the control-plane tenant;
// they also charge the administrative quota, once per call. A delete is
// repeated until it reports deleted, and every repeat (the retire, each drain
// batch of up to 100 holders, the remove) is one call: deleting an item with
// the reported maximum of 1000 holders takes 12 calls, inside the
// administrator's default 30 calls a minute. A larger drain is answered 429
// with Retry-After and continues. PlatformFreshMaximumAge bounds
// the administrator's TOTP confirmation age for them, 0 meaning fifteen
// minutes.
type HTTPAdminAuthorizationConfiguration struct {
	RoleSet, PermissionCheck bool
	Platform                 bool
	// UserDelete selects POST /v1/admin/user-delete; it requires
	// AdminAuthorizationConfiguration.UserDelete and charges the
	// administrative quota.
	UserDelete              bool
	PlatformFreshMaximumAge time.Duration
	MaximumDuration         time.Duration
	AdminNamespace          string
	AdminKey                [32]byte
	Denied                  func(context.Context, organizationhttp.AdminRateEvent) error
	SafeNamespace           string
	Degraded                func(context.Context, identityhttp.SafeRateEvent) error
	EmergencyMaximumKeys    int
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
	clock     session.IssuerClock
	sessionDB sessionpg.Config
	csrf      session.CSRFKey
	cookie    session.CookiePolicy
	origin    identityhttp.Origin
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
	safe      *identityhttp.SafeRateLimiter
	owners    sync.Map // identity.TenantID -> *kernel.AdminRoleService
	deletes   sync.Map // identity.TenantID -> *kernel.AdminUserDeleteService
	// platform is the platform catalog owner, set when HTTP.Platform is.
	platform *kernel.PlatformCatalogService
}

const (
	adminRoleAssignmentHistory    = "identity_admin_role_assignments"
	platformCatalogHistory        = "identity_platform_catalog"
	platformRoleImpactHistory     = "identity_platform_role_impacts"
	platformDeletionHistory       = "identity_platform_deletions"
	platformBuiltinUpgradeHistory = "identity_platform_builtin_upgrades"
	platformBootstrapHistory      = "identity_platform_bootstraps"
	platformDeletionCancelHistory = "identity_platform_deletion_cancels"
	adminRoleAssignmentVersion    = 10100
	platformCatalogVersion        = 10200
	platformRoleImpactVersion     = 10300
	platformDeletionVersion       = 10400
	platformBuiltinUpgradeVersion = 10450
	platformBootstrapVersion      = 10500
	platformDeletionCancelVersion = 10600
)

func validateAdminAuthorizationSelection(c StoreConfiguration) error {
	a := c.AdminAuthorization
	if a == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_admin_authorization"}
	if err := validateAdminUserDeleteSelection(c); err != nil {
		return err
	}
	if a.Policy == nil || a.PolicyID == "" || a.GlobalAuthorityID == "" || a.AuditRetentionVersion == 0 || a.KeyAuthority == ([32]byte{}) || a.SecurityLog == nil ||
		a.Coordinator.QueryPolicy == nil || a.Coordinator.AdmissionPolicy == nil || a.CatalogDuration <= 0 || a.CatalogDuration > 10*time.Second {
		return invalid
	}
	h := a.HTTP
	if h == nil {
		return nil
	}
	if h.Platform && a.ControlPlaneTenantID == "" || h.PlatformFreshMaximumAge < 0 || h.PlatformFreshMaximumAge > session.PlatformAdminMaximumAge {
		return invalid
	}
	if !h.RoleSet && !h.PermissionCheck && !h.Platform && !h.UserDelete || c.HTTPRate == nil || c.Session == nil || c.PasswordSignin == nil || c.PasswordSignin.TOTP == nil ||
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
	if a.UserDelete != nil {
		// The owner is built per tenant on first use; build one now so a bad
		// manifest, reason set or retention policy fails startup.
		if _, err := state.newDeleteService("reference-startup-check"); err != nil {
			return nil, invalid
		}
	}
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
	state.sessionDB, state.csrf, state.cookie, state.clock = login.Session, login.CSRFKey, login.Issuance.Cookie, validation.Clock
	state.origin = identityhttp.Origin(c.PasswordSignin.PreAuth.Origin)
	if h.RoleSet || h.Platform || h.UserDelete {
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
	if h.Platform {
		if state.platform, err = state.platformService(); err != nil {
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

// AuthorizationService resolves the tenant owner for permission checks. HTTP
// gets only AdminPermissionCheck: the wrapper refuses AdminUserRoleSet, which
// HTTP reaches solely through RoleSetOwner's admission-checked entry point.
func (s *adminAuthorizationState) AuthorizationService(tenant identity.TenantID) (authorization.AuthorizationService, error) {
	owner, err := s.service(tenant)
	if err != nil {
		return nil, err
	}
	return permissionCheckOnly{owner: owner}, nil
}

type permissionCheckOnly struct{ owner *kernel.AdminRoleService }

func (p permissionCheckOnly) AdminPermissionCheck(ctx context.Context, r authorization.AdminPermissionCheckRequest) (authorization.AdminPermissionCheckResult, error) {
	return p.owner.AdminPermissionCheck(ctx, r)
}

func (permissionCheckOnly) AdminUserRoleSet(context.Context, authorization.AdminUserRoleSetRequest) (authorization.AdminUserRoleSetResult, error) {
	failure, err := authorization.NewAdminUserRoleSetError(authorization.AdminUserRoleSetForbidden, 0, "")
	if err != nil {
		return authorization.AdminUserRoleSetResult{}, identity.UnavailableError{}
	}
	return authorization.AdminUserRoleSetResult{}, failure
}

// RoleSetOwner resolves the tenant's role set owner for HTTP. It only ever
// exposes the admission-checked entry point: HTTP never reaches the plain
// v5 AdminUserRoleSet.
func (s *adminAuthorizationState) RoleSetOwner(tenant identity.TenantID) (authorizationhttp.RoleSetOwner, error) {
	owner, err := s.service(tenant)
	if err != nil {
		return nil, err
	}
	return adminRoleSetOwner{owner: owner, tenant: tenant, recheck: adminSessionRecheck{Sessions: s.sessions, Clock: s.clock, Store: s.sessionDB, CSRFKey: s.csrf}}, nil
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
	owner   *kernel.AdminRoleService
	tenant  identity.TenantID
	recheck adminSessionRecheck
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
// The admission must be bound to the exact request the Work executes, then
// the shared session recheck runs.
func (o adminRoleSetOwner) admit(admission session.AdminRoleSetAdmission) func(context.Context, kernel.Work, authorization.AdminUserRoleSetRequest) error {
	return func(ctx context.Context, w kernel.Work, executed authorization.AdminUserRoleSetRequest) error {
		intent, err := authorizationhttp.RoleSetIntent(o.tenant, executed)
		tenant, user, ok := admission.Actor()
		if err != nil || !ok || tenant != o.tenant || executed.Actor.Kind != authorization.SubjectUser || string(executed.Actor.ID) != string(user) || admission.Intent() != intent {
			return identity.ForbiddenError{}
		}
		return requireAdminSession(ctx, w, o.recheck, admission.Caller(), admission.CSRFToken(), admission.Validate)
	}
}

// adminSessionRecheck is the session store an in-Work recheck reads. Clock is
// the session service's own clock, the one its custody deadlines are on.
type adminSessionRecheck struct {
	Sessions *session.SessionService
	Clock    session.IssuerClock
	Store    sessionpg.Config
	CSRFKey  session.CSRFKey
}

// requireAdminSession is the in-Work half of an administrator cookie
// admission, shared by the role set and platform owners. It runs before the
// owner's own row locks:
//   - the stored session and family must still be active and the CSRF
//     synchronizer must still match (sessionpg.RequireCSRF, FOR SHARE until
//     the Work ends); the store judges those rows on the database clock;
//   - validate, the admission's own Validate, judges the original custody
//     deadlines on the session service's clock, the clock they were set on,
//     so database-ahead skew cannot turn into a permanent refusal.
//
// A definite refusal is identity.ForbiddenError; session.ErrUnauthenticated,
// session.ErrCSRFDenied and Forbidden from validate are refusals, and
// anything else, such as session.ErrUnavailable or a store outage, is
// returned as is. Callers bind the admission to their request intent before
// calling it.
func requireAdminSession(ctx context.Context, w kernel.Work, store adminSessionRecheck, caller session.Session, token session.CSRFToken, validate func(*session.SessionService, time.Time) error) error {
	if err := sessionpg.RequireCSRF(ctx, w, store.Store, caller, token, store.CSRFKey); err != nil {
		return err
	}
	err := validate(store.Sessions, store.Clock.Now())
	switch {
	case err == nil:
		return nil
	case errors.Is(err, session.ErrUnauthenticated), errors.Is(err, session.ErrCSRFDenied), errors.As(err, new(identity.ForbiddenError)):
		return identity.ForbiddenError{}
	default:
		return err
	}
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
	// impact history, which requires both, then the deletion history, the
	// built-in upgrade history and the bootstrap record, which deploy tooling
	// writes once through PlatformCatalogSetup.BootstrapAdministrator, then the
	// delete-cancel history.
	assignments := kernel.AdminRoleAssignmentMigrationSource{Base: fixedMigrationSource(catalog[0].history), Version: adminRoleAssignmentVersion}
	platform := kernel.PlatformCatalogMigrationSource{Base: assignments, Version: platformCatalogVersion}
	impacts := kernel.PlatformRoleImpactMigrationSource{Base: platform, Version: platformRoleImpactVersion}
	deletions := kernel.PlatformDeletionMigrationSource{Base: impacts, Version: platformDeletionVersion}
	upgrades := kernel.PlatformBuiltinUpgradeMigrationSource{Base: deletions, Version: platformBuiltinUpgradeVersion}
	bootstrap := kernel.PlatformBootstrapMigrationSource{Base: upgrades, Version: platformBootstrapVersion}
	history, err := (kernel.PlatformDeletionCancelMigrationSource{Base: bootstrap, Version: platformDeletionCancelVersion}).Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) < 7 {
		return nil, identity.InvalidInputError{Field: "reference_admin_authorization_migrations"}
	}
	steps := history[len(history)-7:]
	for i, item := range []struct {
		namespace string
		guard     migrationGuard
	}{
		{adminRoleAssignmentHistory, migrationGuard{version: adminRoleAssignmentVersion, schema: "identity", tables: []string{"user_role_assignments", "user_role_assignment_updates"}}},
		{platformCatalogHistory, migrationGuard{version: platformCatalogVersion, schema: "identity", tables: []string{"platform_authorities", "platform_roles"},
			triggers: []migrationTrigger{
				{table: "platform_policy_versions", name: "platform_policy_versions_immutable", function: "platform_catalog_history_immutable", before: true, row: true, update: true, del: true},
				{table: "platform_policy_versions", name: "platform_policy_versions_no_truncate", function: "platform_catalog_history_immutable", before: true, truncate: true},
				{table: "platform_role_statements", name: "platform_role_statements_require_revision", function: "platform_catalog_require_revision", row: true, insert: true, update: true, del: true},
				{table: "platform_role_versions", name: "platform_role_versions_immutable", function: "platform_catalog_history_immutable", before: true, row: true, update: true, del: true},
				{table: "platform_role_versions", name: "platform_role_versions_no_truncate", function: "platform_catalog_history_immutable", before: true, truncate: true},
				{table: "platform_roles", name: "platform_roles_require_revision", function: "platform_catalog_require_revision", row: true, insert: true, update: true, del: true},
				{table: "platform_statement_versions", name: "platform_statement_versions_immutable", function: "platform_catalog_history_immutable", before: true, row: true, update: true, del: true},
				{table: "platform_statement_versions", name: "platform_statement_versions_no_truncate", function: "platform_catalog_history_immutable", before: true, truncate: true},
				{table: "platform_statements", name: "platform_statements_require_revision", function: "platform_catalog_require_revision", row: true, insert: true, update: true, del: true},
			}}},
		{platformRoleImpactHistory, migrationGuard{version: platformRoleImpactVersion, schema: "identity", tables: []string{"platform_role_impacts"},
			triggers: []migrationTrigger{
				{table: "platform_role_impacts", name: "platform_role_impacts_immutable", function: "platform_catalog_history_immutable", before: true, row: true, update: true, del: true},
				{table: "platform_role_impacts", name: "platform_role_impacts_no_truncate", function: "platform_catalog_history_immutable", before: true, truncate: true},
			}}},
		{platformDeletionHistory, migrationGuard{version: platformDeletionVersion, schema: "identity", tables: []string{"platform_deletion_starts", "platform_deletion_finishes"},
			triggers: []migrationTrigger{
				{table: "platform_deletion_finishes", name: "platform_deletion_finishes_immutable", function: "platform_catalog_history_immutable", before: true, row: true, update: true, del: true},
				{table: "platform_deletion_finishes", name: "platform_deletion_finishes_no_truncate", function: "platform_catalog_history_immutable", before: true, truncate: true},
				{table: "platform_deletion_starts", name: "platform_deletion_starts_immutable", function: "platform_catalog_history_immutable", before: true, row: true, update: true, del: true},
				{table: "platform_deletion_starts", name: "platform_deletion_starts_no_truncate", function: "platform_catalog_history_immutable", before: true, truncate: true},
			}}},
		{platformBuiltinUpgradeHistory, migrationGuard{version: platformBuiltinUpgradeVersion, schema: "identity", tables: []string{"platform_builtin_upgrades"},
			triggers: []migrationTrigger{
				{table: "platform_builtin_upgrades", name: "platform_builtin_upgrades_immutable", function: "platform_catalog_history_immutable", before: true, row: true, update: true, del: true},
				{table: "platform_builtin_upgrades", name: "platform_builtin_upgrades_no_truncate", function: "platform_catalog_history_immutable", before: true, truncate: true},
			}}},
		{platformBootstrapHistory, migrationGuard{version: platformBootstrapVersion, schema: "identity", tables: []string{"platform_bootstraps"},
			triggers: []migrationTrigger{
				{table: "platform_bootstraps", name: "platform_bootstraps_immutable", function: "platform_catalog_history_immutable", before: true, row: true, update: true, del: true},
				{table: "platform_bootstraps", name: "platform_bootstraps_no_truncate", function: "platform_catalog_history_immutable", before: true, truncate: true},
			}}},
		{platformDeletionCancelHistory, migrationGuard{version: platformDeletionCancelVersion, schema: "identity", tables: []string{"platform_deletion_cancels"},
			triggers: []migrationTrigger{
				{table: "platform_deletion_cancels", name: "platform_deletion_cancels_immutable", function: "platform_catalog_history_immutable", before: true, row: true, update: true, del: true},
				{table: "platform_deletion_cancels", name: "platform_deletion_cancels_no_truncate", function: "platform_catalog_history_immutable", before: true, truncate: true},
			}}},
	} {
		step := steps[i]
		if step.Version() != item.guard.version {
			return nil, identity.InvalidInputError{Field: "reference_admin_authorization_migrations"}
		}
		catalog = append(catalog, migrationHistory{namespace: item.namespace, history: []migrations.Migration{step}, owners: map[migrations.Version]ModuleID{step.Version(): "identity/postgres"}, guards: []migrationGuard{item.guard}})
	}
	return catalog, nil
}
