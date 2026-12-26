package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const (
	adminUserRoleSetAction  = "identity.admin.user-role-set"
	adminUserRoleSetEvent   = "identity.user.roles_changed.v1"
	adminUserRoleSetSubject = "identity.user"
	// adminUserRoleSetRecord is the kernel plan and audit subject type.
	adminUserRoleSetRecord = "user_role_assignment"
	// adminSelfTargetResource is the separate policy resource an actor must be
	// allowed on before it may replace its own assignment.
	adminSelfTargetResource = "identity.admin.self-target"
)

func adminUserRoleSetOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/authorization", OperationID: adminUserRoleSetAction, SchemaID: "identity.admin.user-role-set.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// AdminRoleCatalog is the deployment's authorization catalog. It grants
// nothing. Implementations must be bounded, honor ctx and support concurrent
// calls.
//
// CurrentRevision returns the positive revision each new role set is decided
// and validated at; it is called before the Work. ContainsAssignment runs
// inside the role set's Work before any user row is locked. It must read only
// through w's SQL, with no other I/O while the Work holds locks, and must hold
// the catalog revision against concurrent catalog changes (for example FOR
// SHARE) until the Work ends. It reports false for an unknown or deleted ID,
// returns authorization.ErrRevisionConflict when rev is no longer current, and
// returns another error only for an outage or cancellation. After a catalog
// deletion commits, AdminRoleService.RewriteRemovedAssignment drains the
// assignments that still hold the deleted ID.
//
// Deletion is two-phase: the catalog first marks an ID retiring, which still
// grants and still counts as known, then RewriteRemovedAssignment drains its
// holders, then the catalog removes it. Retiring runs inside the same Work
// under the same rules as ContainsAssignment and returns the subset of the
// listed IDs that are retiring at rev. A role set may keep a retiring ID a
// user already holds but may not add one.
type AdminRoleCatalog interface {
	CurrentRevision(context.Context) (authorization.Revision, error)
	ContainsAssignment(ctx context.Context, w Work, rev authorization.Revision, roles []authorization.RoleID, statements []authorization.StatementID) (bool, error)
	Retiring(ctx context.Context, w Work, rev authorization.Revision, roles []authorization.RoleID, statements []authorization.StatementID) ([]authorization.RoleID, []authorization.StatementID, error)
}

// AdminRoleServiceConfig selects the native administrative role assignment
// owner. Coordinator must set QueryPolicy and AdmissionPolicy: retries and
// recovery observe the original command under current receipt authority. Policy
// decides the administrative action at the catalog's current revision, which
// is bound into the command; Catalog validates referenced IDs at that revision
// inside the same Work. KeyAuthority derives each original
// command identity from the request's idempotency key, tenant, actor and
// target; rotate it only with every in-flight command reconciled.
type AdminRoleServiceConfig struct {
	Coordinator           CoordinatorConfig
	Audit, Lifecycle      Contributor
	Policy                authorization.Service
	Catalog               AdminRoleCatalog
	PolicyID              string
	AuditRetentionVersion uint64
	KeyAuthority          [32]byte
	Clock                 clock.Clock
	// SecurityLog receives one structured warning per policy or escalation
	// denial refused before reservation, which writes no journal or audit
	// record. It is not rate limited here: callers rate limit the operation
	// upstream (rate.admin), which bounds these records too.
	SecurityLog *slog.Logger
}

// Format redacts the key authority.
func (AdminRoleServiceConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AdminRoleServiceConfig(redacted)"))
}

// AdminRoleService owns identity.admin.user-role-set for one tenant. The
// caller must authenticate the request's Actor before calling; this owner
// authorizes it, enforces that an actor can only grant or remove roles and
// statements it holds itself, and commits the complete assignment with the
// target's user authority epoch advance in one original command.
type AdminRoleService struct {
	pool   *database.Pool
	domain *Repository
	config AdminRoleServiceConfig
	tenant identity.TenantID
}

// NewAdminRoleService borrows the pool and kernel repository.
func NewAdminRoleService(pool *database.Pool, domain *Repository, tenant identity.TenantID, c AdminRoleServiceConfig) (*AdminRoleService, error) {
	if pool == nil || pool.Raw() == nil || domain == nil || !adminDirectoryID(string(tenant)) || nilAdminDependency(c.Policy) || nilAdminDependency(c.Catalog) || nilAdminDependency(c.Audit) || nilAdminDependency(c.Lifecycle) || nilAdminDependency(c.Clock) || c.SecurityLog == nil || c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil || !validCommandQueryPolicy(*c.Coordinator.QueryPolicy) || !validCommandQueryPolicy(*c.Coordinator.AdmissionPolicy) || c.PolicyID == "" || c.AuditRetentionVersion == 0 || c.KeyAuthority == ([32]byte{}) {
		return nil, identity.InvalidInputError{Field: "admin_role_service"}
	}
	return &AdminRoleService{pool: pool, domain: domain, config: c, tenant: tenant}, nil
}

func nilAdminDependency(v any) bool { return nilQueryDependency(v) }

// adminDirectoryID mirrors the identity.directory_id domain: 1..128 bytes
// without control characters or spaces.
func adminDirectoryID(v string) bool {
	if len(v) < 1 || len(v) > 128 {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || r == ' ' || r >= 0x80 && r <= 0x9f {
			return false
		}
	}
	return true
}

func roleSetError(kind authorization.AdminUserRoleSetErrorKind) error {
	failure, err := authorization.NewAdminUserRoleSetError(kind, 0, "")
	if err != nil {
		return identity.UnavailableError{}
	}
	return failure
}

func roleSetUnknown(id identity.CommandID) error {
	failure, err := authorization.NewAdminUserRoleSetError(authorization.AdminUserRoleSetUnknownCommit, 0, authorization.CommandID(id))
	if err != nil {
		return identity.UnavailableError{}
	}
	return failure
}

func roleSetFailure(ctx context.Context, err error) error {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return roleSetError(authorization.AdminUserRoleSetCancelled)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return roleSetError(authorization.AdminUserRoleSetDeadlineExceeded)
	case errors.As(err, new(identity.ConflictError)):
		return roleSetError(authorization.AdminUserRoleSetConflict)
	case errors.As(err, new(identity.ForbiddenError)):
		return roleSetError(authorization.AdminUserRoleSetForbidden)
	case errors.As(err, new(identity.InvalidInputError)):
		return roleSetError(authorization.AdminUserRoleSetInvalidInput)
	default:
		return roleSetError(authorization.AdminUserRoleSetUnavailable)
	}
}

// adminAssignment is one user's complete current direct assignment.
type adminAssignment struct {
	roles      []authorization.RoleID
	statements []authorization.StatementID
}

func (a adminAssignment) wire() (string, string, error) {
	roles, err := json.Marshal(a.roles)
	if err != nil {
		return "", "", err
	}
	statements, err := json.Marshal(a.statements)
	if err != nil {
		return "", "", err
	}
	return string(roles), string(statements), nil
}

// digest is the hex SHA-256 of the canonical assignment, recorded in the audit
// instead of the IDs themselves.
func (a adminAssignment) digest() string {
	roles, statements, err := a.wire()
	if err != nil {
		return ""
	}
	sum := sha256.Sum256([]byte(roles + "\x00" + statements))
	return hex.EncodeToString(sum[:])
}

func (p *adminRoleSetPhase) cause() string {
	if p.rewrite != nil {
		return "catalog-rewrite"
	}
	return "admin-set"
}

func decodeAdminAssignment(roles, statements string) (adminAssignment, error) {
	var out adminAssignment
	if json.Unmarshal([]byte(roles), &out.roles) != nil || json.Unmarshal([]byte(statements), &out.statements) != nil || len(out.roles) > 128 || len(out.statements) > 256 {
		return adminAssignment{}, identity.UnavailableError{}
	}
	if out.roles == nil {
		out.roles = []authorization.RoleID{}
	}
	if out.statements == nil {
		out.statements = []authorization.StatementID{}
	}
	return out, nil
}

// grants reports whether every element of changed is held by the actor.
func adminHolds[T comparable](held, changed []T) bool {
	for _, item := range changed {
		if !slices.Contains(held, item) {
			return false
		}
	}
	return true
}

// adminChanged returns the elements added or removed between two sets.
func adminChanged[T comparable](before, after []T) []T {
	var out []T
	for _, item := range after {
		if !slices.Contains(before, item) {
			out = append(out, item)
		}
	}
	for _, item := range before {
		if !slices.Contains(after, item) {
			out = append(out, item)
		}
	}
	return out
}

// withinActor enforces no privilege escalation: every role and statement the
// update adds or removes must be in the actor's own current assignment.
func withinActor(actor, before, after adminAssignment) bool {
	return adminHolds(actor.roles, adminChanged(before.roles, after.roles)) && adminHolds(actor.statements, adminChanged(before.statements, after.statements))
}

const adminAssignmentReadSQL = `SELECT u.authority_version::text,u.status,coalesce(a.role_ids::text,'[]'),coalesce(a.statement_ids::text,'[]')
 FROM identity.users u LEFT JOIN identity.user_role_assignments a USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND u.user_id=$2`

func (s *AdminRoleService) readAssignment(ctx context.Context, user identity.UserID) (uint64, string, adminAssignment, error) {
	var version, status, roles, statements string
	if err := s.pool.Raw().QueryRow(ctx, adminAssignmentReadSQL, string(s.tenant), string(user)).Scan(&version, &status, &roles, &statements); err != nil {
		return 0, "", adminAssignment{}, err
	}
	parsed, err := strconv.ParseUint(version, 10, 64)
	if err != nil || parsed == 0 {
		return 0, "", adminAssignment{}, identity.UnavailableError{}
	}
	a, err := decodeAdminAssignment(roles, statements)
	return parsed, status, a, err
}

func (s *AdminRoleService) decide(ctx context.Context, rev authorization.Revision, actor authorization.Subject, resourceType authorization.ResourceType, target identity.UserID) (bool, error) {
	d, err := s.config.Policy.Decide(ctx, authorization.DecisionContext{PolicyRevision: rev, Request: authorization.Request{
		Subject: actor, Action: authorization.Action(adminUserRoleSetAction), Tenant: authorization.TenantID(s.tenant),
		Resource:    authorization.Resource{Type: resourceType, ID: authorization.ResourceID(target)},
		Environment: authorization.Environment{Time: s.config.Clock.Now()},
	}})
	if err != nil || d.Revision != rev {
		return false, identity.UnavailableError{}
	}
	return d.Outcome == authorization.Allow, nil
}

func denied(rev authorization.Revision) authorization.AdminUserRoleSetResult {
	return authorization.AdminUserRoleSetResult{Decision: authorization.Decision{Outcome: authorization.Deny, Revision: rev}}
}

// commandID derives the original command from the request key, so a retry
// with the same key reaches the same journal entry and intent fingerprint.
func (s *AdminRoleService) commandID(r authorization.AdminUserRoleSetRequest) (identity.CommandID, error) {
	digest, err := r.IdempotencyKey.Digest(s.config.KeyAuthority[:])
	if err != nil {
		return "", identity.InvalidInputError{Field: "admin_role_set_key"}
	}
	mac := hmac.New(sha256.New, s.config.KeyAuthority[:])
	_, _ = mac.Write([]byte("identity.admin.user-role-set.command.v1\x00"))
	for _, part := range []string{string(s.tenant), string(r.Actor.ID), string(r.Target.ID)} {
		_, _ = mac.Write([]byte(strconv.Itoa(len(part))))
		_, _ = mac.Write([]byte{0})
		_, _ = mac.Write([]byte(part))
	}
	_, _ = mac.Write(digest[:])
	raw := mac.Sum(nil)[:16]
	raw[0] |= 1 // never the reserved all-zero command
	return identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
}

// AdminUserRoleSet implements authorization.AuthorizationService. A policy or
// escalation denial returns an explicit Deny result without writing.
func (s *AdminRoleService) AdminUserRoleSet(ctx context.Context, r authorization.AdminUserRoleSetRequest) (authorization.AdminUserRoleSetResult, error) {
	return s.roleSet(ctx, r, nil, nil)
}

// AdminUserRoleSetWithAdmission is AdminUserRoleSet for a transport whose
// administrator session custody must hold inside the protected Work, as the
// admin session revoke owner requires. admit runs first in the Work, before
// the catalog check and the user locks, reading only through w, and receives
// the exact request the Work executes so it can compare the admission's
// bound request intent with it.
//
// admit returns identity.ForbiddenError for a definite refusal: a session
// that is not current, a stored synchronizer that does not match, or an
// intent that differs. That refusal is journaled, so a same-key retry returns
// the same Unauthenticated error. Any other error is an outage: the Work
// aborts with a journaled dependency-failure, a definite NotCommitted, and
// the attempt and every same-key retry return Unavailable, never
// Unauthenticated. Unavailable means nothing was committed: retry with a new
// request key.
//
// Locks: admit may take FOR SHARE locks on the administrator's own session
// rows (the session store's CSRF recheck does), and nothing else; it must not
// take FOR UPDATE locks or retain w. They are taken before the catalog
// revision and the user rows. Owners that revoke sessions inside their Work
// after a credential or user step lock the other way round, users before
// sessions (credential admission locks users FOR UPDATE, then password reset
// and admin password set revoke the user's sessions). A role set racing such
// a change to its own administrator can therefore lose a deadlock (40P01).
// That abort is an ordinary in-Work outage: it is journaled as a
// dependency-failure and answered Unavailable, never Unauthenticated, and the
// client retries with a new request key.
func (s *AdminRoleService) AdminUserRoleSetWithAdmission(ctx context.Context, r authorization.AdminUserRoleSetRequest, admit func(context.Context, Work, authorization.AdminUserRoleSetRequest) error) (authorization.AdminUserRoleSetResult, error) {
	if admit == nil {
		return authorization.AdminUserRoleSetResult{}, roleSetError(authorization.AdminUserRoleSetInvalidInput)
	}
	return s.roleSet(ctx, r, nil, admit)
}

func (s *AdminRoleService) roleSet(ctx context.Context, r authorization.AdminUserRoleSetRequest, rewrite *adminRewrite, admit func(context.Context, Work, authorization.AdminUserRoleSetRequest) error) (authorization.AdminUserRoleSetResult, error) {
	var zero authorization.AdminUserRoleSetResult
	if s == nil || ctx == nil || r.Validate() != nil || r.Actor.Kind != authorization.SubjectUser || !adminDirectoryID(string(r.Actor.ID)) || !adminDirectoryID(string(r.Target.ID)) {
		return zero, roleSetError(authorization.AdminUserRoleSetInvalidInput)
	}
	r = r.Clone()
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	actorID, targetID := identity.UserID(r.Actor.ID), identity.UserID(r.Target.ID)
	rev, err := s.config.Catalog.CurrentRevision(bounded)
	if err != nil || rev == 0 {
		return zero, roleSetFailure(bounded, identity.UnavailableError{})
	}
	id, err := s.commandID(r)
	if err != nil {
		return zero, roleSetFailure(bounded, err)
	}
	// The actor's authority is read before the policy decision. Every later
	// read, including the one under the user locks, must still see this
	// version, so an authority change that commits after the decision is a
	// conflict rather than a stale admission.
	actorVersion, actorStatus, _, err := s.readAssignment(bounded, actorID)
	if errors.Is(err, pgx.ErrNoRows) {
		actorStatus, err = "", nil
	}
	if err != nil {
		return zero, roleSetFailure(bounded, err)
	}
	allowed, err := s.decide(bounded, rev, r.Actor, adminUserRoleSetSubject, targetID)
	if err != nil {
		return zero, roleSetFailure(bounded, err)
	}
	if allowed && actorID == targetID {
		if allowed, err = s.decide(bounded, rev, r.Actor, adminSelfTargetResource, targetID); err != nil {
			return zero, roleSetFailure(bounded, err)
		}
	}
	if !allowed {
		s.logDenial(bounded, id, r, rev, rewrite, "policy")
		return denied(rev), nil
	}
	if actorStatus != string(identity.StatusActive) {
		s.logDenial(bounded, id, r, rev, rewrite, "inactive_actor")
		return denied(rev), nil
	}
	phase := &adminRoleSetPhase{service: s, input: r, revision: rev, rewrite: rewrite, admit: admit, actor: actorID, actorVersion: actorVersion, target: targetID, after: adminAssignment{roles: r.RoleIDs, statements: r.PermissionIDs}}
	if phase.after.roles == nil {
		phase.after.roles = []authorization.RoleID{}
	}
	if phase.after.statements == nil {
		phase.after.statements = []authorization.StatementID{}
	}
	roles, statements, err := phase.after.wire()
	if err != nil {
		return zero, roleSetError(authorization.AdminUserRoleSetInvalidInput)
	}
	phase.binding = identity.CommandBinding{CommandID: id, TenantID: s.tenant, UserID: targetID, ActorID: identity.ActorID(actorID), ActorKind: authzv3.SubjectUser, OperationID: adminUserRoleSetAction, PolicyID: s.config.PolicyID, PolicyVersion: uint64(rev), SchemaID: adminUserRoleSetOperation().SchemaID, SchemaVersion: 1, CorrelationID: string(id), RecordID: string(targetID)}
	fields := []identity.FeatureField{
		{Name: "admin.role-set.roles", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: roles}},
		{Name: "admin.role-set.statements", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: statements}},
		{Name: "admin.role-set.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: r.ExpectedVersion}},
		// The catalog revision is frozen into the intent: a retry of the same
		// key replays this command at this revision.
		{Name: "admin.role-set.catalog-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(rev)}},
	}
	if rewrite != nil {
		fields = append(fields, identity.FeatureField{Name: "admin.role-set.removed", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: rewrite.key()}})
	}
	phase.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: phase.binding, Operation: adminUserRoleSetOperation(), Fields: fields})
	if err != nil {
		return zero, roleSetError(authorization.AdminUserRoleSetInvalidInput)
	}
	return s.execute(bounded, phase)
}

// recoveryScope builds the receipt read for the original command. The caller
// revision is the receipt policy's own version, not the catalog revision.
func (s *AdminRoleService) recoveryScope(p *adminRoleSetPhase, receipts *CommandQueryPolicy) (identity.RecoveryQuery, authzv3.DecisionContext) {
	b := p.binding
	caller := authzv3.DecisionContext{PolicyRevision: authzv3.Revision(receipts.PolicyVersion), CorrelationID: string(b.CommandID), Request: authzv3.Request{Subject: authzv3.Subject{Kind: authzv3.SubjectUser, ID: authzv3.SubjectID(p.actor)}, Action: authzv3.Action(adminUserRoleSetAction), Tenant: authzv3.TenantID(s.tenant), Resource: authzv3.Resource{Type: adminUserRoleSetSubject, ID: authzv3.ResourceID(p.target)}}}
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}, caller
}

func (s *AdminRoleService) execute(ctx context.Context, p *adminRoleSetPhase) (authorization.AdminUserRoleSetResult, error) {
	var zero authorization.AdminUserRoleSetResult
	registry, err := NewContributorRegistry([]Contributor{s.domain, p, s.config.Audit, s.config.Lifecycle})
	if err != nil {
		return zero, roleSetError(authorization.AdminUserRoleSetUnavailable)
	}
	coordinator, err := NewCoordinator(s.pool, registry, s.config.Coordinator)
	if err != nil {
		return zero, roleSetError(authorization.AdminUserRoleSetUnavailable)
	}
	query, caller := s.recoveryScope(p, s.config.Coordinator.AdmissionPolicy)
	admission, err := coordinator.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return s.terminal(ctx, p, admission.Record, err)
	}
	if !admission.Absent {
		return s.recover(ctx, p, coordinator, admission.Record)
	}
	// Escalation is checked against current state before reserving and again
	// under the row locks inside Work.
	version, targetStatus, before, err := s.readAssignment(ctx, p.target)
	if err != nil {
		return zero, roleSetFailure(ctx, err)
	}
	// Only an active target can receive assignments; deleted, anonymized,
	// suspended or pending users are refused before anything is reserved.
	// A catalog rewrite only drops a deleted ID, so it reaches every user.
	if version != p.input.ExpectedVersion || !p.targetAdmitted(targetStatus) {
		return zero, roleSetError(authorization.AdminUserRoleSetConflict)
	}
	actorVersion, actorStatus, actor, err := s.readAssignment(ctx, p.actor)
	if err != nil {
		return zero, roleSetFailure(ctx, err)
	}
	if actorVersion != p.actorVersion {
		return zero, roleSetError(authorization.AdminUserRoleSetConflict)
	}
	if actorStatus != string(identity.StatusActive) || !p.withinActor(actor, before) {
		reason := "escalation"
		if actorStatus != string(identity.StatusActive) {
			reason = "inactive_actor"
		}
		s.logDenial(ctx, p.binding.CommandID, p.input, p.revision, p.rewrite, reason)
		return denied(p.revision), nil
	}
	p.before = before
	//glippy:ignore callee-drops-context -- This closed kernel mutation selects only the synchronous in-memory codec, never the OAuth callback codecs; reservation retains the bounded caller context.
	plan, err := p.plan(coordinator, registry)
	if err != nil {
		return zero, roleSetError(authorization.AdminUserRoleSetUnavailable)
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, p.binding, p.command, plan)
	if reservation == (Reservation{}) && (result.Outcome == identity.CommitOutcomeInProgress || result.Outcome == identity.CommitOutcomeConflict || errors.As(err, new(identity.ConflictError))) {
		observed, observeErr := coordinator.ObserveCommandAdmission(ctx, query, caller)
		if observeErr != nil {
			return s.terminal(ctx, p, observed.Record, observeErr)
		}
		if !observed.Absent {
			return s.recover(ctx, p, coordinator, observed.Record)
		}
		return zero, roleSetUnknown(p.binding.CommandID)
	}
	if err != nil || reservation == (Reservation{}) {
		return zero, roleSetFailure(ctx, err)
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return zero, roleSetUnknown(p.binding.CommandID)
	}
	//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
	defer func() { _, _ = coordinator.Abort(work, identity.UnavailableError{}) }()
	provisional, err := coordinator.ApplyFeature(ctx, work, p.command)
	if err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		result, err = coordinator.Abort(work, err)
		return s.outcome(ctx, p, result, err)
	}
	if p.denied {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		_, _ = coordinator.Abort(work, identity.ForbiddenError{})
		return denied(p.revision), nil
	}
	//glippy:ignore callee-drops-context -- Commit uses the original execution deadline; only failure rollback uses Abort's bounded detached cleanup.
	result, err = coordinator.Commit(work, provisional)
	return s.outcome(ctx, p, result, err)
}

func (s *AdminRoleService) outcome(ctx context.Context, p *adminRoleSetPhase, result identity.CommandResult, err error) (authorization.AdminUserRoleSetResult, error) {
	var zero authorization.AdminUserRoleSetResult
	if p.denied {
		return denied(p.revision), nil
	}
	if p.rejection != 0 {
		return zero, p.rejectionError()
	}
	var typed TypedFeatureFailureError
	if errors.As(err, &typed) && (typed.Code == FeatureFailureAdminRoleUnknownID || typed.Code == FeatureFailureAdminRoleRetiringID) {
		return zero, roleSetError(authorization.AdminUserRoleSetInvalidInput)
	}
	if errors.As(err, &typed) && typed.Code == FeatureFailureAdminRoleSessionRefused {
		return zero, roleSetError(authorization.AdminUserRoleSetUnauthenticated)
	}
	if errors.As(err, &typed) && typed.Code == FeatureFailureAdminRoleCatalogMoved {
		return zero, adminCatalogMovedError{conflict: roleSetError(authorization.AdminUserRoleSetConflict)}
	}
	if result.Outcome == identity.CommitOutcomeConflict || errors.As(err, new(identity.ConflictError)) {
		return zero, roleSetError(authorization.AdminUserRoleSetConflict)
	}
	if errors.As(err, new(identity.ForbiddenError)) {
		// An in-Work denial terminalizes the original command; a same-key
		// retry recovers it as the same explicit Deny as the first call.
		return denied(p.revision), nil
	}
	if result.Outcome == identity.CommitOutcomeNotCommitted && err == nil {
		return zero, roleSetError(authorization.AdminUserRoleSetUnavailable)
	}
	// An in-Work outage aborts with a journaled dependency-failure: a definite
	// NotCommitted, not an unknown. The original key keeps replaying it, so a
	// client retries with a new key.
	if result.Outcome == identity.CommitOutcomeNotCommitted && errors.As(err, new(identity.UnavailableError)) {
		return zero, roleSetError(authorization.AdminUserRoleSetUnavailable)
	}
	// Cancellation and deadline expiry that the abort could still journal
	// (classes cancelled and deadline-exceeded) are definite too, replayed on
	// the original key, so a client retries with a new key. A caller deadline
	// that leaves the abort no time to terminalize stays pending and is
	// reported as an unknown commit for recovery.
	if result.Outcome == identity.CommitOutcomeNotCommitted && errors.As(err, new(identity.CancelledError)) {
		return zero, roleSetError(authorization.AdminUserRoleSetCancelled)
	}
	if result.Outcome == identity.CommitOutcomeNotCommitted && errors.As(err, new(identity.DeadlineExceededError)) {
		return zero, roleSetError(authorization.AdminUserRoleSetDeadlineExceeded)
	}
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding != p.binding || result.Feature == nil || result.Feature.Operation != adminUserRoleSetOperation() || result.Feature.BeforeVersion != p.input.ExpectedVersion || result.Feature.AfterVersion != p.input.ExpectedVersion+1 {
		if errors.As(err, new(identity.NotCommittedError)) {
			return zero, roleSetFailure(ctx, err)
		}
		return zero, roleSetUnknown(p.binding.CommandID)
	}
	return s.committed(ctx, p)
}

// committed returns the original command's result from its own update record,
// never from a later assignment.
func (s *AdminRoleService) committed(ctx context.Context, p *adminRoleSetPhase) (authorization.AdminUserRoleSetResult, error) {
	var zero authorization.AdminUserRoleSetResult
	var version, roles, statements string
	err := s.pool.Raw().QueryRow(ctx, `SELECT authority_version::text,role_ids::text,statement_ids::text FROM identity.user_role_assignment_updates WHERE command_id=$1 AND tenant_id=$2 AND user_id=$3 AND actor_id=$4`, string(p.binding.CommandID), string(s.tenant), string(p.target), string(p.actor)).Scan(&version, &roles, &statements)
	if errors.Is(err, pgx.ErrNoRows) && s.targetAnonymized(ctx, p.target) {
		// Anonymization erased the target's role-set evidence, so the
		// original receipt is gone for good: the replay is refused.
		return zero, roleSetError(authorization.AdminUserRoleSetForbidden)
	}
	if err != nil {
		return zero, roleSetUnknown(p.binding.CommandID)
	}
	parsed, err := strconv.ParseUint(version, 10, 64)
	stored, decodeErr := decodeAdminAssignment(roles, statements)
	if err != nil || decodeErr != nil || parsed != p.input.ExpectedVersion+1 || !slices.Equal(stored.roles, p.after.roles) || !slices.Equal(stored.statements, p.after.statements) {
		return zero, roleSetError(authorization.AdminUserRoleSetConflict)
	}
	out := authorization.AdminUserRoleSetResult{
		Decision:         authorization.Decision{Outcome: authorization.Allow, Revision: p.revision},
		Projection:       authorization.SubjectProjection{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(p.target)}, Roles: roleStrings(stored.roles), StatementIDs: stored.statements, Revision: authorization.Revision(parsed)},
		AuthorityVersion: parsed,
	}
	if out.Validate(p.input) != nil {
		return zero, roleSetError(authorization.AdminUserRoleSetUnavailable)
	}
	return out, nil
}

// targetAnonymized reports whether the user is pending or past
// anonymization; a read failure reports false, keeping the unknown class.
func (s *AdminRoleService) targetAnonymized(ctx context.Context, user identity.UserID) bool {
	var anonymized bool
	err := s.pool.Raw().QueryRow(ctx, `SELECT u.status='anonymized' OR to_jsonb(u)->>'privacy_disposition'='anonymization-pending' FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$2`, string(s.tenant), string(user)).Scan(&anonymized)
	return err == nil && anonymized
}

func roleStrings(ids []authorization.RoleID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = string(id)
	}
	return out
}

// adopt binds p to the original command a retry observed. A retry may arrive
// after the catalog advanced: it replays the original command at the revision
// bound into it, and every other binding field must match exactly.
func (p *adminRoleSetPhase) adopt(record CommandRecord) bool {
	original := record.Binding
	original.PolicyVersion = p.binding.PolicyVersion
	if record.Feature == nil || *record.Feature != adminUserRoleSetOperation() || original != p.binding || record.Binding.PolicyVersion == 0 {
		return false
	}
	p.binding, p.revision = record.Binding, authorization.Revision(record.Binding.PolicyVersion)
	return true
}

// terminal maps an observation that read the original command's terminal
// failure, such as an in-Work denial, to that command's original outcome.
func (s *AdminRoleService) terminal(ctx context.Context, p *adminRoleSetPhase, record CommandRecord, err error) (authorization.AdminUserRoleSetResult, error) {
	if record.Binding.CommandID != p.binding.CommandID || record.Outcome != identity.CommitOutcomeNotCommitted {
		return authorization.AdminUserRoleSetResult{}, roleSetFailure(ctx, err)
	}
	if !p.adopt(record) {
		return authorization.AdminUserRoleSetResult{}, roleSetError(authorization.AdminUserRoleSetConflict)
	}
	return s.outcome(ctx, p, identity.CommandResult{Binding: record.Binding, Outcome: record.Outcome}, err)
}

func (s *AdminRoleService) recover(ctx context.Context, p *adminRoleSetPhase, c *Coordinator, record CommandRecord) (authorization.AdminUserRoleSetResult, error) {
	var zero authorization.AdminUserRoleSetResult
	if !p.adopt(record) {
		return zero, roleSetError(authorization.AdminUserRoleSetConflict)
	}
	q, caller := s.recoveryScope(p, s.config.Coordinator.QueryPolicy)
	recovered, err := c.RecoverFeatureCommand(ctx, q, caller)
	if recovered.Outcome == identity.CommitOutcomeCommitted && err == nil {
		return s.committed(ctx, p)
	}
	return s.outcome(ctx, p, recovered, err)
}

type adminRoleSetPhase struct {
	service       *AdminRoleService
	input         authorization.AdminUserRoleSetRequest
	revision      authorization.Revision
	actor, target identity.UserID
	// actorVersion is the actor's authority version read before the policy
	// decision; the preflight and the locked read must both still see it.
	actorVersion uint64
	// before is the target's assignment the preflight read.
	before adminAssignment
	// admit rechecks transport session custody inside the Work, or is nil.
	admit func(context.Context, Work, authorization.AdminUserRoleSetRequest) error
	// rewrite is set only for a catalog deletion's per-user rewrite.
	rewrite *adminRewrite
	after   adminAssignment
	binding identity.CommandBinding
	command identity.Command
	denied  bool
	// rejection is the client-facing kind of a catalog rejection inside Work:
	// unknown IDs or a catalog revision that moved past the bound one.
	rejection     authorization.AdminUserRoleSetErrorKind
	revisionMoved bool
}

// logDenial records a denial refused before reservation: by policy, by the
// no-escalation rule or for an inactive actor. It names the
// command, actor and target and counts the change; it carries no role or
// statement IDs and no request key.
// The record is built from the request and its derived command ID, so a
// policy denial logs before any command is constructed.
func (s *AdminRoleService) logDenial(ctx context.Context, id identity.CommandID, r authorization.AdminUserRoleSetRequest, rev authorization.Revision, rewrite *adminRewrite, reason string) {
	cause := "admin-set"
	if rewrite != nil {
		cause = "catalog-rewrite"
	}
	s.config.SecurityLog.LogAttrs(ctx, slog.LevelWarn, "identity.admin.user-role-set.denied",
		slog.String("event", "identity.admin.user-role-set.denied"),
		slog.String("reason", reason),
		slog.String("cause", cause),
		slog.String("command_id", string(id)),
		slog.String("tenant_id", string(s.tenant)),
		slog.String("actor_id", string(r.Actor.ID)),
		slog.String("target_id", string(r.Target.ID)),
		slog.Uint64("catalog_revision", uint64(rev)),
		slog.Int("role_count", len(r.RoleIDs)),
		slog.Int("statement_count", len(r.PermissionIDs)),
	)
}

// ErrAdminRoleCatalogMoved marks a role set refused because the catalog
// revision it was decided at is no longer current. The error is also an
// *authorization.AdminUserRoleSetError of kind Conflict, so callers that do
// not distinguish it still map it to 409; the HTTP owner gives it its own
// error code.
var ErrAdminRoleCatalogMoved = errors.New("identity: admin role catalog revision moved")

type adminCatalogMovedError struct{ conflict error }

func (e adminCatalogMovedError) Error() string { return e.conflict.Error() }
func (e adminCatalogMovedError) Unwrap() []error {
	return []error{e.conflict, ErrAdminRoleCatalogMoved}
}

func (p *adminRoleSetPhase) rejectionError() error {
	if p.revisionMoved {
		return adminCatalogMovedError{conflict: roleSetError(authorization.AdminUserRoleSetConflict)}
	}
	return roleSetError(p.rejection)
}

// withinActor applies the no-escalation rule. A catalog rewrite's removed ID
// no longer exists in the catalog, so removing it is exempt; anything it
// adds, such as a replacement role, must still be held by the actor.
func (p *adminRoleSetPhase) withinActor(actor, before adminAssignment) bool {
	if p.rewrite == nil {
		return withinActor(actor, before, p.after)
	}
	exempt := before
	exempt.roles = slices.DeleteFunc(slices.Clone(exempt.roles), func(id authorization.RoleID) bool { return id == p.rewrite.role })
	exempt.statements = slices.DeleteFunc(slices.Clone(exempt.statements), func(id authorization.StatementID) bool { return id == p.rewrite.statement })
	return withinActor(actor, exempt, p.after)
}

func (p *adminRoleSetPhase) targetAdmitted(status string) bool {
	return p.rewrite != nil || status == string(identity.StatusActive)
}

// containmentSet is what must exist in the catalog. A role set checks its
// whole assignment. A rewrite checks only what it adds, such as the
// replacement: IDs the user already held may themselves be deleted or
// retiring, and dropping them later must stay possible.
func (p *adminRoleSetPhase) containmentSet() adminAssignment {
	if p.rewrite == nil {
		return adminAssignment{roles: slices.Clone(p.after.roles), statements: slices.Clone(p.after.statements)}
	}
	return adminAssignment{roles: adminAdded(p.before.roles, p.after.roles), statements: adminAdded(p.before.statements, p.after.statements)}
}

// adminAdded returns the elements of after missing from before.
func adminAdded[T comparable](before, after []T) []T {
	out := []T{}
	for _, id := range after {
		if !slices.Contains(before, id) {
			out = append(out, id)
		}
	}
	return out
}

// adminSubset reports whether every element of part is in whole.
func adminSubset[T comparable](part, whole []T) bool {
	for _, id := range part {
		if !slices.Contains(whole, id) {
			return false
		}
	}
	return true
}

// adminAdds reports whether any of ids is missing from held, that is, would
// be added by the command.
func adminAdds[T comparable](held, ids []T) bool {
	for _, id := range ids {
		if !slices.Contains(held, id) {
			return true
		}
	}
	return false
}

func lockAdminUser(ctx context.Context, w Work, tenant string, user identity.UserID) (uint64, string, error) {
	rows, err := w.Query(ctx, `SELECT authority_version::text,status FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, tenant, string(user))
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, "", err
		}
		return 0, "", identity.ForbiddenError{}
	}
	var version, status string
	if rows.Scan(&version, &status) != nil || rows.Next() || rows.Err() != nil {
		return 0, "", identity.UnavailableError{}
	}
	parsed, err := strconv.ParseUint(version, 10, 64)
	if err != nil || parsed == 0 {
		return 0, "", identity.UnavailableError{}
	}
	return parsed, status, nil
}

func readAdminAssignment(ctx context.Context, w Work, tenant string, user identity.UserID) (adminAssignment, error) {
	rows, err := w.Query(ctx, `SELECT role_ids::text,statement_ids::text FROM identity.user_role_assignments WHERE tenant_id=$1 AND user_id=$2`, tenant, string(user))
	if err != nil {
		return adminAssignment{}, err
	}
	defer rows.Close()
	roles, statements := "[]", "[]"
	if rows.Next() {
		if rows.Scan(&roles, &statements) != nil || rows.Next() {
			return adminAssignment{}, identity.UnavailableError{}
		}
	}
	if rows.Err() != nil {
		return adminAssignment{}, identity.UnavailableError{}
	}
	return decodeAdminAssignment(roles, statements)
}

func (*adminRoleSetPhase) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/authorization/postgres", ContractID: "identity.admin.user-role-set", Version: 1}
}

func (*adminRoleSetPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{adminUserRoleSetOperation()}
}

func (p *adminRoleSetPhase) ValidateFeatureCommand(command identity.Command, plan CommandPlan) error {
	invalid := identity.InvalidInputError{Field: "admin_role_set_command"}
	if p == nil || p.service == nil || command != p.command {
		return invalid
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != p.binding || spec.Operation != adminUserRoleSetOperation() || p.input.ExpectedVersion == ^uint64(0) {
		return invalid
	}
	feature := FeatureRegistration{Contributor: p.Descriptor(), Operation: adminUserRoleSetOperation()}
	lifecycle := LifecyclePlan{EventType: adminUserRoleSetEvent, BeforeVersion: p.input.ExpectedVersion, AfterVersion: p.input.ExpectedVersion + 1}
	if plan.SubjectType != adminUserRoleSetRecord || plan.Feature == nil || *plan.Feature != feature || plan.Lifecycle == nil || *plan.Lifecycle != lifecycle || len(plan.Audits) != 1 {
		return invalid
	}
	if a := plan.Audits[0]; a.EventType != adminUserRoleSetAction || a.RetentionClass != "protected" || a.RetentionPolicyVersion != p.service.config.AuditRetentionVersion {
		return invalid
	}
	return nil
}

func (p *adminRoleSetPhase) plan(c *Coordinator, registry *ContributorRegistry) (CommandPlan, error) {
	b := p.binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return CommandPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: p.service.config.Clock.Now().UTC().Truncate(time.Microsecond), Action: adminUserRoleSetAction, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed", Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: adminUserRoleSetRecord, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": adminUserRoleSetRecord, "aggregate.before_version": strconv.FormatUint(p.input.ExpectedVersion, 10), "aggregate.after_version": strconv.FormatUint(p.input.ExpectedVersion+1, 10), "retention.class": "protected",
		"admin.role-set.role_count": strconv.Itoa(len(p.after.roles)), "admin.role-set.statement_count": strconv.Itoa(len(p.after.statements)), "admin.role-set.assignment_digest": p.after.digest(), "admin.role-set.cause": p.cause()}})
	if err != nil {
		return CommandPlan{}, err
	}
	digest, err := FeatureAuditBindingDigest(b, adminUserRoleSetOperation(), adminUserRoleSetRecord, record)
	if err != nil {
		return CommandPlan{}, err
	}
	return c.PrepareCommandPlan(b, p.command, CommandPlan{Contributors: registry.Descriptors(), SubjectType: adminUserRoleSetRecord, Feature: &FeatureRegistration{Contributor: p.Descriptor(), Operation: adminUserRoleSetOperation()}, Lifecycle: &LifecyclePlan{EventType: adminUserRoleSetEvent, BeforeVersion: p.input.ExpectedVersion, AfterVersion: p.input.ExpectedVersion + 1}, Audits: []AuditPlan{{EventType: adminUserRoleSetAction, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: p.service.config.AuditRetentionVersion, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
}

func (p *adminRoleSetPhase) check(ctx context.Context, w Work, command identity.Command, applying bool) error {
	b, feature, _, err := w.FeatureScope(p)
	if err != nil || command != p.command || b != p.binding || feature.Operation != adminUserRoleSetOperation() {
		return identity.ForbiddenError{}
	}
	if applying {
		return w.RequireFeatureCommand(ctx, p, command)
	}
	return nil
}

// ApplyFeature locks the actor and target users, rechecks the expected epoch
// and the no-escalation rule under those locks, writes the complete
// assignment and its original update record, and advances the target's user
// authority epoch, which invalidates the target's sessions.
func (p *adminRoleSetPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := p.check(ctx, w, command, true); err != nil {
		return identity.FeatureReceipt{}, err
	}
	// Transport session custody is rechecked first, inside this Work.
	if p.admit != nil {
		err := p.admit(ctx, w, p.input.Clone())
		switch {
		case errors.As(err, new(identity.ForbiddenError)):
			p.rejection = authorization.AdminUserRoleSetUnauthenticated
			return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, FeatureFailureAdminRoleSessionRefused)
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			// Keep the cancellation class so the abort journals it.
			return identity.FeatureReceipt{}, err
		case err != nil:
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
	}
	// The catalog revision is locked before any user row, the same order a
	// catalog deletion takes, so the two cannot deadlock.
	checked := p.containmentSet()
	known, err := p.service.config.Catalog.ContainsAssignment(ctx, w, p.revision, checked.roles, checked.statements)
	switch {
	// Catalog refusals are journaled with a finite code, so a same-key retry
	// recovers the original InvalidInput or moved-catalog Conflict.
	case errors.Is(err, authorization.ErrRevisionConflict):
		p.rejection, p.revisionMoved = authorization.AdminUserRoleSetConflict, true
		return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, FeatureFailureAdminRoleCatalogMoved)
	case err != nil:
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	case !known:
		p.rejection = authorization.AdminUserRoleSetInvalidInput
		return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, FeatureFailureAdminRoleUnknownID)
	}
	// Retiring IDs are read before the user locks too; which of them this
	// command adds is decided against the target's assignment under its lock.
	retiringRoles, retiringStatements, err := p.service.config.Catalog.Retiring(ctx, w, p.revision, slices.Clone(p.after.roles), slices.Clone(p.after.statements))
	if errors.Is(err, authorization.ErrRevisionConflict) {
		p.rejection, p.revisionMoved = authorization.AdminUserRoleSetConflict, true
		return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, FeatureFailureAdminRoleCatalogMoved)
	}
	if err != nil || !adminSubset(retiringRoles, p.after.roles) || !adminSubset(retiringStatements, p.after.statements) {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	if p.rewrite != nil {
		// The escalation exemption holds only for an ID the catalog is
		// retiring, or no longer has, at the bound revision.
		present, err := p.service.config.Catalog.ContainsAssignment(ctx, w, p.revision, p.rewrite.roles(), p.rewrite.statements())
		var retiring bool
		if err == nil && present {
			var roles []authorization.RoleID
			var statements []authorization.StatementID
			roles, statements, err = p.service.config.Catalog.Retiring(ctx, w, p.revision, p.rewrite.roles(), p.rewrite.statements())
			retiring = slices.Equal(roles, p.rewrite.roles()) && slices.Equal(statements, p.rewrite.statements())
		}
		if errors.Is(err, authorization.ErrRevisionConflict) {
			p.rejection, p.revisionMoved = authorization.AdminUserRoleSetConflict, true
			return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, FeatureFailureAdminRoleCatalogMoved)
		}
		if err != nil {
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		if present && !retiring {
			p.rejection = authorization.AdminUserRoleSetConflict
			return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
		}
	}
	tenant := string(p.service.tenant)
	// Lock both users rows first, in user ID order, the same order every role
	// set and rewrite takes, so concurrent changes cannot deadlock.
	users := []identity.UserID{p.actor, p.target}
	slices.Sort(users)
	users = slices.Compact(users)
	type lockedUser struct {
		version uint64
		status  string
		value   adminAssignment
	}
	states := make(map[identity.UserID]lockedUser, len(users))
	for _, user := range users {
		version, status, err := lockAdminUser(ctx, w, tenant, user)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		states[user] = lockedUser{version: version, status: status}
	}
	// A separate statement after the locks reads the assignments committed
	// before them, so a concurrent demotion of the actor is seen here.
	for _, user := range users {
		value, err := readAdminAssignment(ctx, w, tenant, user)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		state := states[user]
		state.value = value
		states[user] = state
	}
	actor, target := states[p.actor], states[p.target]
	if target.version != p.input.ExpectedVersion || target.version == ^uint64(0) || !p.targetAdmitted(target.status) {
		return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
	}
	// A rewrite checked only what it adds against the preflight assignment;
	// if the locked assignment means it adds anything else, state moved.
	if p.rewrite != nil && (!adminSubset(adminAdded(target.value.roles, p.after.roles), checked.roles) || !adminSubset(adminAdded(target.value.statements, p.after.statements), checked.statements)) {
		return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
	}
	// A retiring ID may stay with a user who holds it but not be added.
	if adminAdds(target.value.roles, retiringRoles) || adminAdds(target.value.statements, retiringStatements) {
		p.rejection = authorization.AdminUserRoleSetInvalidInput
		return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, FeatureFailureAdminRoleRetiringID)
	}
	if actor.status != string(identity.StatusActive) || !p.withinActor(actor.value, target.value) {
		p.denied = true
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	// The actor's authority must be the one the preflight checked.
	if actor.version != p.actorVersion {
		return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
	}
	roles, statements, err := p.after.wire()
	if err != nil {
		return identity.FeatureReceipt{}, identity.InvalidInputError{Field: "admin_role_set_assignment"}
	}
	now := p.service.config.Clock.Now().UTC().Truncate(time.Microsecond)
	if _, err := w.Exec(ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES($1,$2,$3::jsonb,$4::jsonb,$5)
 ON CONFLICT(tenant_id,user_id) DO UPDATE SET role_ids=EXCLUDED.role_ids,statement_ids=EXCLUDED.statement_ids,updated_at=EXCLUDED.updated_at`, tenant, string(p.target), roles, statements, now); err != nil {
		return identity.FeatureReceipt{}, err
	}
	next := strconv.FormatUint(p.input.ExpectedVersion+1, 10)
	if _, err := w.Exec(ctx, `INSERT INTO identity.user_role_assignment_updates(command_id,tenant_id,user_id,actor_id,authority_version,role_ids,statement_ids,committed_at) VALUES($1,$2,$3,$4,$5::numeric,$6::jsonb,$7::jsonb,$8)`, string(p.binding.CommandID), tenant, string(p.target), string(p.actor), next, roles, statements, now); err != nil {
		return identity.FeatureReceipt{}, err
	}
	count, err := w.Exec(ctx, `UPDATE identity.users SET authority_version=authority_version+1,version=version+1 WHERE tenant_id=$1 AND user_id=$2 AND authority_version=$3::numeric`, tenant, string(p.target), strconv.FormatUint(p.input.ExpectedVersion, 10))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
	}
	return identity.FeatureReceipt{Operation: adminUserRoleSetOperation(), BeforeVersion: p.input.ExpectedVersion, AfterVersion: p.input.ExpectedVersion + 1}, nil
}

func (p *adminRoleSetPhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	return p.check(ctx, w, command, false)
}

func (p *adminRoleSetPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	b, feature, _, err := w.FeatureScope(p)
	if err != nil || feature.Operation != adminUserRoleSetOperation() {
		return RecoveryUnknown, identity.InvalidInputError{Field: "admin_role_set_recovery"}
	}
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity.user_role_assignment_updates WHERE command_id=$1)`, string(b.CommandID))
	if err != nil {
		return RecoveryUnknown, err
	}
	defer rows.Close()
	var exists bool
	if !rows.Next() || rows.Scan(&exists) != nil || rows.Next() || rows.Err() != nil {
		return RecoveryUnknown, identity.UnavailableError{}
	}
	if exists {
		return RecoveryCommitted, nil
	}
	return RecoveryNotCommitted, nil
}
