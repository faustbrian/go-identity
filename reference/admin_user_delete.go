package reference

import (
	"cmp"
	"context"
	"slices"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	authorizationhttp "github.com/faustbrian/go-identity/http/authorization"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// AdminUserDeleteConfiguration selects identity.admin.user-delete beside
// the administrative authorization owners. ConsumerContracts is the complete
// 29-entry identity_delete manifest (identity.DeletionConsumers), distinct
// from the anonymization manifest; RetentionPolicyVersion is the configured
// retention policy every request must name; Reasons are the 1..32 registered
// reason codes. Organizations declares how the sole-owner check sees
// organizations; zero is invalid. It requires UserAnonymization, whose
// privacy fence the deletion schema builds on. Every field is validated at
// startup.
type AdminUserDeleteConfiguration struct {
	ConsumerContracts      map[string]kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	Reasons                []identity.PolicyReason
	Organizations          AdminUserDeleteOrganizations
}

// AdminUserDeleteOrganizations is the deployment's deliberate statement of
// where organizations live, for the sole-owner check.
type AdminUserDeleteOrganizations uint8

const (
	// OrganizationsShared reads the organization owner's tables in this
	// database, whether or not this graph composes that owner (it cannot
	// beside a password-MFA administrator session). Unless this graph
	// composes the organization owner, whose migrations install them, the
	// organization owner's base history is a required native-only migration
	// (OrganizationMigrationNamespace) the server is not ready without.
	OrganizationsShared AdminUserDeleteOrganizations = iota + 1
	// OrganizationsAbsent declares that this deployment has no
	// organizations: nobody is a sole owner. Choose it only when no
	// organization owner writes to this database.
	OrganizationsAbsent
)

// OrganizationMigrationNamespace is the organization owner's base history,
// which OrganizationsShared requires installed by that owner's own runner.
const OrganizationMigrationNamespace = "identity_organization"

const (
	userDeletionHistory            = "identity_user_deletion"
	userSelfDeletionHistory        = "identity_user_self_deletion"
	userDeletionAdmissionVersion   = 10500
	adminUserDeleteVersion         = 10501
	adminUserDeleteValidateVersion = 10502
)

func validateAdminUserDeleteSelection(c StoreConfiguration) error {
	a := c.AdminAuthorization
	invalid := identity.InvalidInputError{Field: "reference_admin_user_delete"}
	if a == nil || a.UserDelete == nil {
		if a != nil && a.HTTP != nil && a.HTTP.UserDelete {
			return invalid
		}
		return nil
	}
	u := a.UserDelete
	if c.UserAnonymization == nil || u.Organizations != OrganizationsShared && u.Organizations != OrganizationsAbsent || u.Organizations == OrganizationsAbsent && c.Organization != nil || u.RetentionPolicyVersion == 0 || len(u.Reasons) == 0 || len(u.Reasons) > 32 || len(u.ConsumerContracts) != len(identity.DeletionConsumers()) {
		return invalid
	}
	if _, err := kernel.DeletionConsumerManifestDigest(u.ConsumerContracts); err != nil {
		return invalid
	}
	return nil
}

// deleteService returns the tenant's native deletion owner, built once per
// tenant.
func (s *adminAuthorizationState) deleteService(tenant identity.TenantID) (*kernel.AdminUserDeleteService, error) {
	if owner, ok := s.deletes.Load(tenant); ok {
		return owner.(*kernel.AdminUserDeleteService), nil
	}
	owner, err := s.newDeleteService(tenant)
	if err != nil {
		return nil, err
	}
	actual, _ := s.deletes.LoadOrStore(tenant, owner)
	return actual.(*kernel.AdminUserDeleteService), nil
}

func (s *adminAuthorizationState) newDeleteService(tenant identity.TenantID) (*kernel.AdminUserDeleteService, error) {
	u := s.config.UserDelete
	if u == nil {
		return nil, identity.UnavailableError{}
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	return kernel.NewAdminUserDeleteService(s.pool, s.domain, tenant, kernel.AdminUserDeleteServiceConfig{
		Coordinator: s.config.Coordinator, Audit: audits, Lifecycle: outbox, Policy: s.config.Policy, Catalog: s.catalog, Ownership: ownershipPort(u.Organizations),
		PolicyID: s.config.PolicyID, AuditRetentionVersion: s.config.AuditRetentionVersion, RetentionPolicyVersion: u.RetentionPolicyVersion,
		Reasons: slices.Clone(u.Reasons), ConsumerContracts: u.ConsumerContracts, KeyAuthority: s.config.KeyAuthority, Clock: clock.System{}, SecurityLog: s.config.SecurityLog,
	})
}

func ownershipPort(o AdminUserDeleteOrganizations) kernel.AdminUserDeleteOwnership {
	if o == OrganizationsAbsent {
		return noOrganizations{}
	}
	return organizationOwnership{}
}

// noOrganizations is the deliberately configured port of a deployment with
// no organizations.
type noOrganizations struct{}

func (noOrganizations) SoleOrganizationOwner(context.Context, kernel.Work, identity.TenantID, identity.UserID) (bool, error) {
	return false, nil
}

// organizationOwnership is the sole-owner port over the organization
// owner's schema, read through the deletion's own Work. It first share-locks
// every organization in which the user holds an active membership, of any
// role, in organization order, then share-locks those memberships in the
// same order. Organization writers (owner transfer, promotion, removal) lock
// the organization before its memberships, so taking the locks in the same
// order cannot deadlock with them: each waits for the deletion or is seen
// committed, and none relies on another owner's lock. An active owner
// membership counts in every organization state, archived and
// deletion-pending included: deleting an archived organization's sole owner
// would leave nobody able to delete it. Only a membership that left (not
// active) does not count. An active membership that appears between the two
// reads is a conflict, not silently skipped. A user with more active
// memberships than one bounded read holds is refused definitely
// (postgres.ErrAdminDeleteOwnershipUnbounded); a missing table is an outage.
type organizationOwnership struct{}

const organizationOwnershipLimit = 200

func (organizationOwnership) SoleOrganizationOwner(ctx context.Context, w kernel.Work, tenant identity.TenantID, user identity.UserID) (bool, error) {
	rows, err := w.Query(ctx, `SELECT o.organization_id,o.owner_count FROM organization.organizations o
 WHERE o.tenant_id=$1 AND o.organization_id IN (SELECT m.organization_id FROM organization.memberships m WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.state='active')
 ORDER BY o.organization_id LIMIT 201 FOR SHARE`, string(tenant), string(user))
	if err != nil {
		return false, err
	}
	owners := make(map[string]int64, 8)
	ids := make([]string, 0, 8)
	for rows.Next() {
		var id string
		var count int64
		if rows.Scan(&id, &count) != nil || count < 1 {
			rows.Close()
			return false, identity.UnavailableError{}
		}
		owners[id] = count
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	if len(ids) > organizationOwnershipLimit {
		return false, kernel.ErrAdminDeleteOwnershipUnbounded
	}
	rows, err = w.Query(ctx, `SELECT m.organization_id,m.role FROM organization.memberships m
 WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.state='active'
 ORDER BY m.organization_id LIMIT 201 FOR SHARE`, string(tenant), string(user))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	sole, n := false, 0
	for rows.Next() {
		var id, role string
		if rows.Scan(&id, &role) != nil {
			return false, identity.UnavailableError{}
		}
		count, locked := owners[id]
		if !locked {
			// A membership in an organization not locked above appeared
			// between the reads.
			return false, identity.ConflictError{}
		}
		sole = sole || role == "owner" && count == 1
		n++
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if n > organizationOwnershipLimit {
		return false, kernel.ErrAdminDeleteOwnershipUnbounded
	}
	return sole, nil
}

// UserDeleteOwner resolves the tenant's deletion owner for HTTP; it only ever
// exposes the admission-checked entry point.
func (s *adminAuthorizationState) UserDeleteOwner(tenant identity.TenantID) (authorizationhttp.UserDeleteOwner, error) {
	owner, err := s.deleteService(tenant)
	if err != nil {
		return nil, err
	}
	return adminUserDeleteOwner{owner: owner, tenant: tenant, recheck: adminSessionRecheck{Sessions: s.sessions, Clock: s.clock, Store: s.sessionDB, CSRFKey: s.csrf}}, nil
}

// adminUserDeleteOwner rechecks the route's session admission inside the
// deletion's Work, as the role set owner does.
type adminUserDeleteOwner struct {
	owner   *kernel.AdminUserDeleteService
	tenant  identity.TenantID
	recheck adminSessionRecheck
}

func (o adminUserDeleteOwner) AdminUserDeleteWithAdmission(ctx context.Context, r identity.AdminUserDeleteRequest, admission session.AdminUserDeleteAdmission) (identity.AdminUserDeleteResult, error) {
	return o.owner.AdminUserDeleteWithAdmission(ctx, r, o.admit(admission))
}

// admit binds the admission to the exact request the Work executes, then
// runs the shared session recheck. Only a definite refusal is
// identity.ForbiddenError.
func (o adminUserDeleteOwner) admit(admission session.AdminUserDeleteAdmission) func(context.Context, kernel.Work, identity.AdminUserDeleteRequest) error {
	return func(ctx context.Context, w kernel.Work, executed identity.AdminUserDeleteRequest) error {
		intent, err := authorizationhttp.UserDeleteIntent(o.tenant, executed)
		tenant, user, ok := admission.Actor()
		if err != nil || !ok || tenant != o.tenant || executed.Actor != user || admission.Intent() != intent {
			return identity.ForbiddenError{}
		}
		return requireAdminSession(ctx, w, o.recheck, admission.Caller(), admission.CSRFToken(), admission.Validate)
	}
}

func (s *Server) adminUserDeleteFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	native := s.state.features.adminAuthorization
	if native == nil || native.config.HTTP == nil || !native.config.HTTP.UserDelete {
		return nil, nil
	}
	h := native.config.HTTP
	feature, err := authorizationhttp.NewUserDeleteFeature(authorizationhttp.Config{
		Network: network, Sessions: native.sessions, Cookie: native.cookie, Now: time.Now, MaximumDuration: h.MaximumDuration,
		UserDeleteOwners: native, AdminRate: native.admin, CSRFKey: native.csrf, TrustedOrigins: []identityhttp.Origin{native.origin},
	})
	if err != nil {
		return nil, err
	}
	// Join each request to graph custody so shutdown cancels and drains it.
	ops := feature.Operations()
	for i := range ops {
		ops[i].Handler = s.guardSessionLifetime(ops[i].Handler)
	}
	guarded, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: feature.ID(), Operations: ops})
	if err != nil {
		return nil, err
	}
	return &guarded, nil
}

// adminUserDeleteMigrationCatalog appends the deletion admission schema
// after the user anonymization fence it builds on, when admin or
// self-service deletion is selected. Admin deletion adds its receipt after
// the administrative role assignments; self-service deletion adds the
// password proof consumption of identity.deletion.request after the
// anonymization consumption it stacks on.
func (s StoreSet) adminUserDeleteMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	admin := f != nil && f.adminAuthorization != nil && f.adminAuthorization.config.UserDelete != nil
	self := f != nil && f.selfDeletion != nil
	if !admin && !self {
		return catalog, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_admin_user_delete_migrations"}
	if ctx == nil || len(catalog) == 0 {
		return nil, invalid
	}
	var base, passwords []migrations.Migration
	var fenced, roles, anonymized bool
	for i, h := range catalog {
		switch {
		case i == 0:
			base = append(base, h.history...)
		case h.namespace == "identity_user_anonymization":
			base = append(base, h.history...)
			fenced = true
		case h.namespace == adminRoleAssignmentHistory:
			base = append(base, h.history...)
			roles = true
		}
		// The password lineage the anonymization consumption was built on,
		// then that consumption itself.
		if !anonymized {
			for _, step := range h.history {
				if h.owners[step.Version()] == "identity/password/postgres" || h.namespace == "identity_password_user_anonymization" {
					passwords = append(passwords, step)
				}
			}
			anonymized = h.namespace == "identity_password_user_anonymization"
		}
	}
	if !fenced || admin && !roles || self && !anonymized {
		return nil, invalid
	}
	slices.SortFunc(base, func(a, b migrations.Migration) int { return cmp.Compare(a.Version(), b.Version()) })
	var source migrations.Source = kernel.DeletionMigrationSource{Base: fixedMigrationSource(base), Version: userDeletionAdmissionVersion}
	versions := []migrations.Version{userDeletionAdmissionVersion}
	if admin {
		source = kernel.AdminUserDeleteMigrationSource{Base: source, Version: adminUserDeleteVersion, ValidationVersion: adminUserDeleteValidateVersion}
		versions = append(versions, adminUserDeleteVersion, adminUserDeleteValidateVersion)
	}
	history, err := source.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) < len(versions) {
		return nil, invalid
	}
	steps := slices.Clone(history[len(history)-len(versions):])
	owners := map[migrations.Version]ModuleID{}
	for i, step := range steps {
		if step.Version() != versions[i] {
			return nil, invalid
		}
		owners[step.Version()] = "identity/postgres"
	}
	guards := []migrationGuard{{version: userDeletionAdmissionVersion, schema: "identity", tables: []string{"deletion_requests", "deletion_cascades", "deletion_consumers"}}}
	if admin {
		guards = append(guards, migrationGuard{version: adminUserDeleteVersion, schema: "identity", tables: []string{"admin_user_deletions"}, constraints: []string{"deletion_cascades.deletion_cascades_request_key_scope_check"}})
	}
	catalog = append(catalog, migrationHistory{namespace: userDeletionHistory, history: steps, owners: owners, guards: guards})
	// Self-service deletion's proof consumption has a namespace of its own,
	// so either profile can be enabled after the other without inserting a
	// step below one already installed.
	if self {
		proof, err := (passwordpg.DeletionConsumptionMigrationSource{Base: fixedMigrationSource(passwords),
			AddVersion: selfDeletionPasswordFirst, ValidateVersion: selfDeletionPasswordFirst + 1, CutoverVersion: selfDeletionPasswordFirst + 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		if len(proof) != len(passwords)+3 {
			return nil, invalid
		}
		suffix := slices.Clone(proof[len(passwords):])
		passwordOwners := map[migrations.Version]ModuleID{}
		for _, step := range suffix {
			passwordOwners[step.Version()] = "identity/password/postgres"
		}
		catalog = append(catalog, migrationHistory{namespace: userSelfDeletionHistory, history: suffix, owners: passwordOwners, guards: []migrationGuard{
			{version: selfDeletionPasswordFirst + 2, schema: "identity_password", constraints: []string{"reauthentication_records.reauthentication_consumption_complete"}, constraintValue: identity.DeletionRequestOperation},
		}})
	}
	// Either deletion reading shared organization tables needs them.
	shared := admin && s.state.features.adminAuthorization.config.UserDelete.Organizations == OrganizationsShared ||
		self && f.selfDeletion.organizations == OrganizationsShared
	if !shared || f.organization != nil {
		return catalog, nil
	}
	// The shared organization tables come from the organization owner's own
	// runner; readiness fails closed until they are installed.
	organizations, err := (organizationpg.MigrationSource{Version: 1}).Load(ctx)
	if err != nil || len(organizations) != 1 {
		return nil, invalid
	}
	return append(catalog, migrationHistory{namespace: OrganizationMigrationNamespace, history: organizations, owners: map[migrations.Version]ModuleID{1: "organization/postgres"},
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: "organization", tables: []string{"organizations", "memberships"}}}}), nil
}
