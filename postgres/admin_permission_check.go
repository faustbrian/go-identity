package postgres

import (
	"context"
	"errors"
	"log/slog"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const (
	adminPermissionCheckAction = "identity.admin.permission-check"
	// adminPermissionCheckResource is the tenant-wide policy resource an actor
	// must be allowed on before it may evaluate another subject's access.
	adminPermissionCheckResource = "identity.admin.permission-check"
)

var _ authorization.AuthorizationService = (*AdminRoleService)(nil)

func permissionCheckError(kind authorization.AdminPermissionCheckErrorKind) error {
	failure, err := authorization.NewAdminPermissionCheckError(kind, 0)
	if err != nil {
		return identity.UnavailableError{}
	}
	return failure
}

func permissionCheckFailure(ctx context.Context) error {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return permissionCheckError(authorization.AdminPermissionCheckCancelled)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return permissionCheckError(authorization.AdminPermissionCheckDeadlineExceeded)
	default:
		return permissionCheckError(authorization.AdminPermissionCheckUnavailable)
	}
}

// AdminPermissionCheck implements authorization.AuthorizationService. Only an
// active user allowed on identity.admin.permission-check in this tenant may
// evaluate a policy question, and only for this tenant. The independent
// context is evaluated at its own exact revision, which must be the catalog's
// current one. The result carries only Allow or Deny and that revision:
// matched policy IDs, reasons and traces are dropped so the check reveals no
// policy contents, and NotApplicable is reported as Deny. A refused actor
// gets Forbidden, never a decision about the evaluated subject, and is
// authorized before the question's revision is compared, so it cannot probe
// the current revision.
//
// The check evaluates the supplied facts as written: the subject, its groups
// and attributes are hypothetical, never looked up. Resolving a real user's
// current attributes before asking is the caller's job. An allowed check is
// recorded at info level with the tenant, the actor and the evaluated
// subject's kind and ID only.
func (s *AdminRoleService) AdminPermissionCheck(ctx context.Context, r authorization.AdminPermissionCheckRequest) (authorization.AdminPermissionCheckResult, error) {
	var zero authorization.AdminPermissionCheckResult
	if s == nil || ctx == nil || r.Validate() != nil || r.Actor.Kind != authorization.SubjectUser || !adminDirectoryID(string(r.Actor.ID)) || r.Context.Request.Tenant != authorization.TenantID(s.tenant) {
		return zero, permissionCheckError(authorization.AdminPermissionCheckInvalidInput)
	}
	r = r.Clone()
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	// The actor is authorized at the current revision before the question's
	// revision is compared, so a refused actor learns nothing about it.
	current, err := s.config.Catalog.CurrentRevision(bounded)
	if err != nil || current == 0 {
		return zero, permissionCheckFailure(bounded)
	}
	// The actor's status and authority are read before the decision. An
	// actor with no user row is refused like an inactive one.
	actorVersion, status, _, err := s.readAssignment(bounded, identity.UserID(r.Actor.ID))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return zero, permissionCheckFailure(bounded)
	}
	allowed, err := s.decideCheck(bounded, current, r.Actor)
	if err != nil {
		return zero, permissionCheckFailure(bounded)
	}
	if !allowed || status != string(identity.StatusActive) {
		reason := "policy"
		if status != string(identity.StatusActive) {
			reason = "inactive_actor"
		}
		s.config.SecurityLog.LogAttrs(bounded, slog.LevelWarn, "identity.admin.permission-check.denied",
			slog.String("event", "identity.admin.permission-check.denied"),
			slog.String("reason", reason),
			slog.String("tenant_id", string(s.tenant)),
			slog.String("actor_id", string(r.Actor.ID)),
		)
		return zero, permissionCheckError(authorization.AdminPermissionCheckForbidden)
	}
	rev := r.Context.PolicyRevision
	if rev != current {
		return zero, permissionCheckError(authorization.AdminPermissionCheckInvalidInput)
	}
	d, err := s.config.Policy.Decide(bounded, r.Context)
	if err != nil || d.Revision != rev {
		return zero, permissionCheckFailure(bounded)
	}
	outcome := authorization.Deny
	if d.Outcome == authorization.Allow {
		outcome = authorization.Allow
	}
	out := authorization.AdminPermissionCheckResult{Decision: authorization.Decision{Outcome: outcome, Revision: rev}}
	if out.Validate(rev) != nil {
		return zero, permissionCheckError(authorization.AdminPermissionCheckUnavailable)
	}
	// An authority change that committed after the actor was read withholds
	// the answer: the actor may no longer be allowed to ask.
	after, afterStatus, _, err := s.readAssignment(bounded, identity.UserID(r.Actor.ID))
	if err != nil || after != actorVersion || afterStatus != string(identity.StatusActive) {
		return zero, permissionCheckFailure(bounded)
	}
	// Who asked about whom, and nothing about the question or its answer.
	s.config.SecurityLog.LogAttrs(bounded, slog.LevelInfo, "identity.admin.permission-check.allowed",
		slog.String("event", "identity.admin.permission-check.allowed"),
		slog.String("tenant_id", string(s.tenant)),
		slog.String("actor_id", string(r.Actor.ID)),
		slog.String("subject_kind", string(r.Context.Request.Subject.Kind)),
		slog.String("subject_id", string(r.Context.Request.Subject.ID)),
	)
	return out, nil
}

func (s *AdminRoleService) decideCheck(ctx context.Context, rev authorization.Revision, actor authorization.Subject) (bool, error) {
	d, err := s.config.Policy.Decide(ctx, authorization.DecisionContext{PolicyRevision: rev, Request: authorization.Request{
		Subject: actor, Action: authorization.Action(adminPermissionCheckAction), Tenant: authorization.TenantID(s.tenant),
		Resource:    authorization.Resource{Type: adminPermissionCheckResource, ID: authorization.ResourceID(s.tenant)},
		Environment: authorization.Environment{Time: s.config.Clock.Now()},
	}})
	if err != nil || d.Revision != rev {
		return false, identity.UnavailableError{}
	}
	return d.Outcome == authorization.Allow, nil
}
