package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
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

// AdminRoleCatalog reports whether every role and statement ID exists in the
// deployment's authorization catalog at an exact policy revision. It grants
// nothing; unknown IDs are rejected before any write. Implementations must be
// bounded, honor ctx and support concurrent calls.
type AdminRoleCatalog interface {
	ContainsAssignment(context.Context, authorization.Revision, []authorization.RoleID, []authorization.StatementID) (bool, error)
}

// AdminRoleServiceConfig selects the native administrative role assignment
// owner. Coordinator must set QueryPolicy and AdmissionPolicy: retries and
// recovery observe the original command under current receipt authority. Policy decides the administrative action at PolicyRevision; Catalog
// validates referenced IDs at that revision. KeyAuthority derives each original
// command identity from the request's idempotency key, tenant, actor and
// target; rotate it only with every in-flight command reconciled.
type AdminRoleServiceConfig struct {
	Coordinator           CoordinatorConfig
	Audit, Lifecycle      Contributor
	Policy                authorization.Service
	Catalog               AdminRoleCatalog
	PolicyID              string
	PolicyRevision        authorization.Revision
	AuditRetentionVersion uint64
	KeyAuthority          [32]byte
	Clock                 clock.Clock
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
	if pool == nil || pool.Raw() == nil || domain == nil || !adminDirectoryID(string(tenant)) || nilAdminDependency(c.Policy) || nilAdminDependency(c.Catalog) || nilAdminDependency(c.Audit) || nilAdminDependency(c.Lifecycle) || nilAdminDependency(c.Clock) || c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil || c.PolicyID == "" || c.PolicyRevision == 0 || c.AuditRetentionVersion == 0 || c.KeyAuthority == ([32]byte{}) {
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

func (s *AdminRoleService) decide(ctx context.Context, actor authorization.Subject, resourceType authorization.ResourceType, target identity.UserID) (bool, error) {
	d, err := s.config.Policy.Decide(ctx, authorization.DecisionContext{PolicyRevision: s.config.PolicyRevision, Request: authorization.Request{
		Subject: actor, Action: authorization.Action(adminUserRoleSetAction), Tenant: authorization.TenantID(s.tenant),
		Resource:    authorization.Resource{Type: resourceType, ID: authorization.ResourceID(target)},
		Environment: authorization.Environment{Time: s.config.Clock.Now()},
	}})
	if err != nil || d.Revision != s.config.PolicyRevision {
		return false, identity.UnavailableError{}
	}
	return d.Outcome == authorization.Allow, nil
}

func (s *AdminRoleService) denied() authorization.AdminUserRoleSetResult {
	return authorization.AdminUserRoleSetResult{Decision: authorization.Decision{Outcome: authorization.Deny, Revision: s.config.PolicyRevision}}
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
	var zero authorization.AdminUserRoleSetResult
	if s == nil || ctx == nil || r.Validate() != nil || r.Actor.Kind != authorization.SubjectUser || !adminDirectoryID(string(r.Actor.ID)) || !adminDirectoryID(string(r.Target.ID)) {
		return zero, roleSetError(authorization.AdminUserRoleSetInvalidInput)
	}
	r = r.Clone()
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	actorID, targetID := identity.UserID(r.Actor.ID), identity.UserID(r.Target.ID)
	allowed, err := s.decide(bounded, r.Actor, adminUserRoleSetSubject, targetID)
	if err != nil {
		return zero, roleSetFailure(bounded, err)
	}
	if allowed && actorID == targetID {
		if allowed, err = s.decide(bounded, r.Actor, adminSelfTargetResource, targetID); err != nil {
			return zero, roleSetFailure(bounded, err)
		}
	}
	if !allowed {
		return s.denied(), nil
	}
	known, err := s.config.Catalog.ContainsAssignment(bounded, s.config.PolicyRevision, slices.Clone(r.RoleIDs), slices.Clone(r.PermissionIDs))
	if err != nil {
		return zero, roleSetFailure(bounded, identity.UnavailableError{})
	}
	if !known {
		return zero, roleSetError(authorization.AdminUserRoleSetInvalidInput)
	}
	id, err := s.commandID(r)
	if err != nil {
		return zero, roleSetFailure(bounded, err)
	}
	phase := &adminRoleSetPhase{service: s, input: r, actor: actorID, target: targetID, after: adminAssignment{roles: r.RoleIDs, statements: r.PermissionIDs}}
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
	phase.binding = identity.CommandBinding{CommandID: id, TenantID: s.tenant, UserID: targetID, ActorID: identity.ActorID(actorID), ActorKind: authzv3.SubjectUser, OperationID: adminUserRoleSetAction, PolicyID: s.config.PolicyID, PolicyVersion: uint64(s.config.PolicyRevision), SchemaID: adminUserRoleSetOperation().SchemaID, SchemaVersion: 1, CorrelationID: string(id), RecordID: string(targetID)}
	fields := []identity.FeatureField{
		{Name: "admin.role-set.roles", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: roles}},
		{Name: "admin.role-set.statements", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: statements}},
		{Name: "admin.role-set.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: r.ExpectedVersion}},
	}
	phase.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: phase.binding, Operation: adminUserRoleSetOperation(), Fields: fields})
	if err != nil {
		return zero, roleSetError(authorization.AdminUserRoleSetInvalidInput)
	}
	return s.execute(bounded, phase)
}

func (s *AdminRoleService) recoveryScope(p *adminRoleSetPhase) (identity.RecoveryQuery, authzv3.DecisionContext) {
	b := p.binding
	caller := authzv3.DecisionContext{PolicyRevision: authzv3.Revision(s.config.PolicyRevision), CorrelationID: string(b.CommandID), Request: authzv3.Request{Subject: authzv3.Subject{Kind: authzv3.SubjectUser, ID: authzv3.SubjectID(p.actor)}, Action: authzv3.Action(adminUserRoleSetAction), Tenant: authzv3.TenantID(s.tenant), Resource: authzv3.Resource{Type: adminUserRoleSetSubject, ID: authzv3.ResourceID(p.target)}}}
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
	query, caller := s.recoveryScope(p)
	admission, err := coordinator.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return zero, roleSetFailure(ctx, err)
	}
	if !admission.Absent {
		return s.recover(ctx, p, coordinator, query, caller, admission.Record)
	}
	// Escalation is checked against current state before reserving and again
	// under the row locks inside Work.
	version, _, before, err := s.readAssignment(ctx, p.target)
	if err != nil {
		return zero, roleSetFailure(ctx, err)
	}
	if version != p.input.ExpectedVersion {
		return zero, roleSetError(authorization.AdminUserRoleSetConflict)
	}
	_, actorStatus, actor, err := s.readAssignment(ctx, p.actor)
	if err != nil {
		return zero, roleSetFailure(ctx, err)
	}
	if actorStatus != string(identity.StatusActive) || !withinActor(actor, before, p.after) {
		return s.denied(), nil
	}
	//glippy:ignore callee-drops-context -- This closed kernel mutation selects only the synchronous in-memory codec, never the OAuth callback codecs; reservation retains the bounded caller context.
	plan, err := p.plan(coordinator, registry)
	if err != nil {
		return zero, roleSetError(authorization.AdminUserRoleSetUnavailable)
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, p.binding, p.command, plan)
	if reservation == (Reservation{}) && (result.Outcome == identity.CommitOutcomeInProgress || result.Outcome == identity.CommitOutcomeConflict || errors.As(err, new(identity.ConflictError))) {
		observed, observeErr := coordinator.ObserveCommandAdmission(ctx, query, caller)
		if observeErr != nil {
			return zero, roleSetFailure(ctx, observeErr)
		}
		if !observed.Absent {
			return s.recover(ctx, p, coordinator, query, caller, observed.Record)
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
		return s.denied(), nil
	}
	//glippy:ignore callee-drops-context -- Commit uses the original execution deadline; only failure rollback uses Abort's bounded detached cleanup.
	result, err = coordinator.Commit(work, provisional)
	return s.outcome(ctx, p, result, err)
}

func (s *AdminRoleService) outcome(ctx context.Context, p *adminRoleSetPhase, result identity.CommandResult, err error) (authorization.AdminUserRoleSetResult, error) {
	var zero authorization.AdminUserRoleSetResult
	if p.denied {
		return s.denied(), nil
	}
	if result.Outcome == identity.CommitOutcomeConflict || errors.As(err, new(identity.ConflictError)) {
		return zero, roleSetError(authorization.AdminUserRoleSetConflict)
	}
	if errors.As(err, new(identity.ForbiddenError)) {
		return zero, roleSetError(authorization.AdminUserRoleSetForbidden)
	}
	if result.Outcome == identity.CommitOutcomeNotCommitted && err == nil {
		return zero, roleSetError(authorization.AdminUserRoleSetUnavailable)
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
	if err != nil {
		return zero, roleSetUnknown(p.binding.CommandID)
	}
	parsed, err := strconv.ParseUint(version, 10, 64)
	stored, decodeErr := decodeAdminAssignment(roles, statements)
	if err != nil || decodeErr != nil || parsed != p.input.ExpectedVersion+1 || !slices.Equal(stored.roles, p.after.roles) || !slices.Equal(stored.statements, p.after.statements) {
		return zero, roleSetError(authorization.AdminUserRoleSetConflict)
	}
	out := authorization.AdminUserRoleSetResult{
		Decision:         authorization.Decision{Outcome: authorization.Allow, Revision: s.config.PolicyRevision},
		Projection:       authorization.SubjectProjection{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(p.target)}, Roles: roleStrings(stored.roles), StatementIDs: stored.statements, Revision: authorization.Revision(parsed)},
		AuthorityVersion: parsed,
	}
	if out.Validate(p.input) != nil {
		return zero, roleSetError(authorization.AdminUserRoleSetUnavailable)
	}
	return out, nil
}

func roleStrings(ids []authorization.RoleID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = string(id)
	}
	return out
}

func (s *AdminRoleService) recover(ctx context.Context, p *adminRoleSetPhase, c *Coordinator, q identity.RecoveryQuery, caller authzv3.DecisionContext, record CommandRecord) (authorization.AdminUserRoleSetResult, error) {
	var zero authorization.AdminUserRoleSetResult
	if record.Feature == nil || *record.Feature != adminUserRoleSetOperation() || record.Binding != p.binding {
		return zero, roleSetError(authorization.AdminUserRoleSetConflict)
	}
	original, err := c.RecoverFeatureCommand(ctx, q, caller)
	if original.Outcome == identity.CommitOutcomeCommitted && err == nil {
		return s.committed(ctx, p)
	}
	return s.outcome(ctx, p, original, err)
}

type adminRoleSetPhase struct {
	service       *AdminRoleService
	input         authorization.AdminUserRoleSetRequest
	actor, target identity.UserID
	after         adminAssignment
	binding       identity.CommandBinding
	command       identity.Command
	denied        bool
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
	record, err := builder.Build(audit.RecordInput{OccurredAt: p.service.config.Clock.Now().UTC().Truncate(time.Microsecond), Action: adminUserRoleSetAction, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed", Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: adminUserRoleSetRecord, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": adminUserRoleSetRecord, "aggregate.before_version": strconv.FormatUint(p.input.ExpectedVersion, 10), "aggregate.after_version": strconv.FormatUint(p.input.ExpectedVersion+1, 10), "retention.class": "protected"}})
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
	tenant := string(p.service.tenant)
	read := func(user identity.UserID) (uint64, string, adminAssignment, error) {
		rows, err := w.Query(ctx, adminAssignmentReadSQL+` FOR UPDATE OF u`, tenant, string(user))
		if err != nil {
			return 0, "", adminAssignment{}, err
		}
		var version, status, roles, statements string
		if !rows.Next() {
			err := rows.Err()
			rows.Close()
			if err == nil {
				err = identity.ForbiddenError{}
			}
			return 0, "", adminAssignment{}, err
		}
		err = rows.Scan(&version, &status, &roles, &statements)
		extra := rows.Next()
		if rowErr := rows.Err(); err == nil {
			err = rowErr
		}
		rows.Close()
		if err != nil || extra {
			return 0, "", adminAssignment{}, identity.UnavailableError{}
		}
		parsed, err := strconv.ParseUint(version, 10, 64)
		if err != nil || parsed == 0 {
			return 0, "", adminAssignment{}, identity.UnavailableError{}
		}
		a, err := decodeAdminAssignment(roles, statements)
		return parsed, status, a, err
	}
	// Lock in a fixed user order so concurrent role sets cannot deadlock.
	users := []identity.UserID{p.actor, p.target}
	slices.Sort(users)
	states := map[identity.UserID]struct {
		version uint64
		status  string
		value   adminAssignment
	}{}
	for _, user := range slices.Compact(users) {
		version, status, value, err := read(user)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		states[user] = struct {
			version uint64
			status  string
			value   adminAssignment
		}{version, status, value}
	}
	actor, target := states[p.actor], states[p.target]
	if target.version != p.input.ExpectedVersion || target.version == ^uint64(0) {
		return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
	}
	if actor.status != string(identity.StatusActive) || !withinActor(actor.value, target.value, p.after) {
		p.denied = true
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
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
