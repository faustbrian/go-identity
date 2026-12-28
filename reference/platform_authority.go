package reference

import (
	"context"
	"errors"
	"fmt"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	platformhttp "github.com/faustbrian/go-identity/http/platform"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// platformService builds the platform catalog owner over the composed graph.
func (s *adminAuthorizationState) platformService() (*kernel.PlatformCatalogService, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	return kernel.NewPlatformCatalogService(s.pool, s.domain, kernel.PlatformCatalogServiceConfig{
		Coordinator: s.config.Coordinator, Audit: audits, Lifecycle: outbox, Policy: s.config.Policy, Catalog: s.catalog,
		ControlPlaneTenantID: s.config.ControlPlaneTenantID, PolicyID: s.config.PolicyID, AuditRetentionVersion: s.config.AuditRetentionVersion,
		KeyAuthority: s.config.KeyAuthority, Clock: clock.System{}, SecurityLog: s.config.SecurityLog,
	})
}

// platformAuthorityOperations returns the platform catalog routes, joined to
// graph custody, or none when they are not selected.
func (s *Server) platformAuthorityOperations(network identityhttp.NetworkConfig) ([]identityhttp.OperationDescriptor, error) {
	native := s.state.features.adminAuthorization
	if native == nil || native.config.HTTP == nil || !native.config.HTTP.Platform {
		return nil, nil
	}
	h := native.config.HTTP
	feature, err := platformhttp.NewFeature(platformhttp.Config{
		Network: network, Sessions: native.sessions, Cookie: native.cookie, Now: time.Now, MaximumDuration: h.MaximumDuration,
		ControlPlaneTenantID: native.config.ControlPlaneTenantID, FreshAdminMaximumAge: h.PlatformFreshMaximumAge,
		Owner:     native.platformOwner(),
		AdminRate: native.admin, CSRFKey: native.csrf, TrustedOrigins: []identityhttp.Origin{native.origin},
	})
	if err != nil {
		return nil, err
	}
	ops := feature.Operations()
	for i := range ops {
		ops[i].Handler = s.guardSessionLifetime(ops[i].Handler)
	}
	return ops, nil
}

// platformOwner is the platform catalog adapter HTTP reaches: only the
// admission-checked entry points, each rechecking the route's session in
// its Work.
func (s *adminAuthorizationState) platformOwner() referencePlatformOwner {
	return referencePlatformOwner{owner: s.platform, tenant: s.config.ControlPlaneTenantID, recheck: adminSessionRecheck{Sessions: s.sessions, Clock: s.clock, Store: s.sessionDB, CSRFKey: s.csrf}}
}

// referencePlatformOwner adapts the native platform catalog owner to the
// routes. Every command it runs rechecks the route's admission inside its
// Work: the admission must be bound to this exact request, and the stored
// session and synchronizer must still match.
type referencePlatformOwner struct {
	owner   *kernel.PlatformCatalogService
	tenant  identity.TenantID
	recheck adminSessionRecheck
}

// admit binds the in-Work recheck to the request the owner executes. The
// admission must be for the control-plane tenant, for the request's own
// actor and for this exact request (its intent); then the shared session
// recheck runs. Each method builds its native request and this admission
// from the same route request in one helper, so they cannot drift.
func (o referencePlatformOwner) admit(admission session.PlatformAdminAdmission, r platformhttp.Request, actor authorization.Subject) kernel.PlatformAdmission {
	return func(ctx context.Context, w kernel.Work) error {
		intent, err := platformhttp.RequestIntent(o.tenant, r)
		tenant, user, ok := admission.Actor()
		if err != nil || !ok || tenant != o.tenant || actor.Kind != authorization.SubjectUser || string(actor.ID) != string(user) || admission.Intent() != intent {
			return identity.ForbiddenError{}
		}
		return requireAdminSession(ctx, w, o.recheck, admission.Caller(), admission.CSRFToken(), admission.Validate)
	}
}

// platformError wraps the native sentinels with the routes' sentinels.
func platformError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, kernel.ErrPlatformCatalogMoved):
		return fmt.Errorf("%w: %w", err, platformhttp.ErrCatalogMoved)
	case errors.Is(err, kernel.ErrPlatformActorMoved):
		return fmt.Errorf("%w: %w", err, platformhttp.ErrActorMoved)
	case errors.Is(err, kernel.ErrPlatformSessionRefused):
		return fmt.Errorf("%w: %w", err, platformhttp.ErrSessionRefused)
	case errors.Is(err, kernel.ErrPlatformDrainReceiptPolicy):
		return fmt.Errorf("%w: %w", err, platformhttp.ErrConfiguration)
	}
	return err
}

func statementResult(s kernel.PlatformStatementUpdateResult) platformhttp.StatementResult {
	return platformhttp.StatementResult{Statement: s.Statement, AffectedRoles: s.AffectedRoles, PolicyVersion: s.PolicyVersion}
}

func (o referencePlatformOwner) statementCreate(r platformhttp.StatementCreate, a session.PlatformAdminAdmission) kernel.PlatformStatementCreateRequest {
	return kernel.PlatformStatementCreateRequest{IdempotencyKey: r.IdempotencyKey, Actor: r.Actor, Statement: r.Statement, Admission: o.admit(a, r, r.Actor)}
}

func (o referencePlatformOwner) statementUpdate(r platformhttp.StatementUpdate, a session.PlatformAdminAdmission) kernel.PlatformStatementUpdateRequest {
	return kernel.PlatformStatementUpdateRequest{IdempotencyKey: r.IdempotencyKey, Actor: r.Actor, StatementID: r.StatementID, ExpectedVersion: r.ExpectedVersion, Replacement: r.Replacement, Admission: o.admit(a, r, r.Actor)}
}

func (o referencePlatformOwner) statementDelete(r platformhttp.StatementDelete, a session.PlatformAdminAdmission) kernel.PlatformStatementDeleteRequest {
	return kernel.PlatformStatementDeleteRequest{Actor: r.Actor, StatementID: r.StatementID, ExpectedVersion: r.ExpectedVersion, DetachFromRoles: r.DetachFromRoles, Admission: o.admit(a, r, r.Actor)}
}

func (o referencePlatformOwner) roleCreate(r platformhttp.RoleCreate, a session.PlatformAdminAdmission) kernel.PlatformRoleCreateRequest {
	return kernel.PlatformRoleCreateRequest{IdempotencyKey: r.IdempotencyKey, Actor: r.Actor, RoleID: r.RoleID, Name: r.Name, StatementIDs: r.StatementIDs, Admission: o.admit(a, r, r.Actor)}
}

func (o referencePlatformOwner) roleUpdate(r platformhttp.RoleUpdate, a session.PlatformAdminAdmission) kernel.PlatformRoleUpdateRequest {
	return kernel.PlatformRoleUpdateRequest{IdempotencyKey: r.IdempotencyKey, Actor: r.Actor, RoleID: r.RoleID, ExpectedVersion: r.ExpectedVersion, Name: r.Name, StatementIDs: r.StatementIDs, Admission: o.admit(a, r, r.Actor)}
}

func (o referencePlatformOwner) roleDelete(r platformhttp.RoleDelete, a session.PlatformAdminAdmission) kernel.PlatformRoleDeleteRequest {
	return kernel.PlatformRoleDeleteRequest{Actor: r.Actor, RoleID: r.RoleID, ExpectedVersion: r.ExpectedVersion, Replacement: r.Replacement, Admission: o.admit(a, r, r.Actor)}
}

func (o referencePlatformOwner) CreateStatement(ctx context.Context, r platformhttp.StatementCreate, a session.PlatformAdminAdmission) (platformhttp.StatementResult, error) {
	out, err := o.owner.CreatePermissionStatement(ctx, o.statementCreate(r, a))
	return platformhttp.StatementResult{Statement: out.Statement, PolicyVersion: out.PolicyVersion}, platformError(err)
}

func (o referencePlatformOwner) UpdateStatement(ctx context.Context, r platformhttp.StatementUpdate, a session.PlatformAdminAdmission) (platformhttp.StatementResult, error) {
	out, err := o.owner.UpdatePermissionStatement(ctx, o.statementUpdate(r, a))
	return statementResult(out), platformError(err)
}

func (o referencePlatformOwner) DeleteStatement(ctx context.Context, r platformhttp.StatementDelete, a session.PlatformAdminAdmission) (platformhttp.DeletionResult, error) {
	out, err := o.owner.DeletePermissionStatement(ctx, o.statementDelete(r, a))
	return deletionResult(out), platformError(err)
}

func (o referencePlatformOwner) CreateRole(ctx context.Context, r platformhttp.RoleCreate, a session.PlatformAdminAdmission) (platformhttp.RoleResult, error) {
	out, err := o.owner.CreateRole(ctx, o.roleCreate(r, a))
	return platformhttp.RoleResult{Role: out.Role, PolicyVersion: out.PolicyVersion}, platformError(err)
}

func (o referencePlatformOwner) UpdateRole(ctx context.Context, r platformhttp.RoleUpdate, a session.PlatformAdminAdmission) (platformhttp.RoleResult, error) {
	out, err := o.owner.UpdateRole(ctx, o.roleUpdate(r, a))
	impact := platformhttp.RoleImpact{AddedStatements: out.Impact.AddedStatements, RemovedStatements: out.Impact.RemovedStatements, Assignments: out.Impact.Assignments, AssignmentsTruncated: out.Impact.AssignmentsTruncated}
	return platformhttp.RoleResult{Role: out.Role, Impact: &impact, PolicyVersion: out.PolicyVersion}, platformError(err)
}

func (o referencePlatformOwner) DeleteRole(ctx context.Context, r platformhttp.RoleDelete, a session.PlatformAdminAdmission) (platformhttp.DeletionResult, error) {
	out, err := o.owner.DeleteRole(ctx, o.roleDelete(r, a))
	return deletionResult(out), platformError(err)
}

func deletionResult(out kernel.PlatformDeletionResult) platformhttp.DeletionResult {
	phase := map[kernel.PlatformDeletionPhase]string{kernel.PlatformDeletionRetiring: "retiring", kernel.PlatformDeletionDraining: "draining", kernel.PlatformDeletionDeleted: "deleted", kernel.PlatformDeletionCancelled: "cancelled"}[out.Phase]
	block := map[kernel.PlatformDrainBlock]string{kernel.PlatformDrainBlockNone: "none", kernel.PlatformDrainBlockReplacementRetired: "replacement_retired", kernel.PlatformDrainBlockReceiptPolicy: "receipt_policy"}[out.DrainBlock]
	return platformhttp.DeletionResult{Phase: phase, Holders: out.Holders, HoldersTruncated: out.HoldersTruncated, Rewritten: out.Rewritten, BlockedTenants: out.BlockedTenants, DrainBlock: block, DetachedRoles: out.DetachedRoles, PolicyVersion: out.PolicyVersion}
}
