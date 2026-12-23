package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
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
	// platformStatementMaxBody is the canonical body size the catalog stores.
	platformStatementMaxBody      = 65536
	platformStatementCreateAction = "identity.platform.permission-statement.create"
	platformStatementUpdateAction = "identity.platform.permission-statement.update"
	// platformResourceType is the policy resource every platform catalog
	// action is decided on; the built-in statements grant it.
	platformResourceType = "identity.platform"
	// platformStatementRecord is the kernel plan and audit subject type.
	platformStatementRecord = "platform_permission_statement"
)

func platformStatementOperation(action string) identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/authorization", OperationID: action, SchemaID: action + ".native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// platformCatalogOperation reports the platform catalog commands, whose
// receipts are authorized on the identity.platform resource and the catalog
// item they change, not on the actor's user resource.
func platformCatalogOperation(id string) bool {
	return id == platformStatementCreateAction || id == platformStatementUpdateAction
}

func platformStatementEvent(action string) string {
	if action == platformStatementCreateAction {
		return "identity.platform.permission_statement.created.v1"
	}
	return "identity.platform.permission_statement.updated.v1"
}

// PlatformCatalogServiceConfig selects the native platform catalog owner.
// Coordinator must set QueryPolicy and AdmissionPolicy: retries and recovery
// observe the original command under current receipt authority. Policy
// decides each platform action at the catalog's current policy version, which
// is bound into the command; the Work rejects the command if the catalog has
// moved by then. KeyAuthority derives each original command identity from
// the request's idempotency key, the actor and the target; rotate it only
// with every in-flight command reconciled.
type PlatformCatalogServiceConfig struct {
	Coordinator CoordinatorConfig
	Audit       Contributor
	Lifecycle   Contributor
	Policy      authorization.Service
	Catalog     *PlatformCatalog
	// ControlPlaneTenantID is the tenant whose users administer the platform
	// and whose journal partition records catalog commands.
	ControlPlaneTenantID  identity.TenantID
	PolicyID              string
	AuditRetentionVersion uint64
	KeyAuthority          [32]byte
	Clock                 clock.Clock
	// SecurityLog receives one structured warning per denial refused before
	// reservation, which writes no journal or audit record. Callers rate
	// limit the operations upstream (rate.admin), which bounds these too.
	SecurityLog *slog.Logger
}

// Format redacts the key authority.
func (PlatformCatalogServiceConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PlatformCatalogServiceConfig(redacted)"))
}

// PlatformCatalogService owns the platform catalog's statement and role
// commands. The caller must authenticate the request's Actor as a fresh
// control-plane administrator before calling; this owner authorizes the
// action, requires the actor to be an active control-plane user whose
// authority has not moved since the decision, and commits each change with
// the catalog's policy version advance in one original command.
//
// The actor is read and authorized before a same-key retry observes the
// original command, so a retry by an actor suspended since the original, or
// no longer allowed, gets ForbiddenError rather than the original result.
//
// Every write loads the whole current catalog inside its Work, under the
// exclusive revision lock, to recompute the catalog digest; the catalog caps
// (PlatformCatalogMaxStatements, PlatformCatalogMaxRoles) bound that read.
type PlatformCatalogService struct {
	pool   *database.Pool
	domain *Repository
	config PlatformCatalogServiceConfig
}

// NewPlatformCatalogService borrows the pool and kernel repository.
func NewPlatformCatalogService(pool *database.Pool, domain *Repository, c PlatformCatalogServiceConfig) (*PlatformCatalogService, error) {
	if pool == nil || pool.Raw() == nil || domain == nil || c.Catalog == nil || !adminDirectoryID(string(c.ControlPlaneTenantID)) || nilAdminDependency(c.Policy) || nilAdminDependency(c.Audit) || nilAdminDependency(c.Lifecycle) || nilAdminDependency(c.Clock) || c.SecurityLog == nil || c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil || !validCommandQueryPolicy(*c.Coordinator.QueryPolicy) || !validCommandQueryPolicy(*c.Coordinator.AdmissionPolicy) || c.PolicyID == "" || c.AuditRetentionVersion == 0 || c.KeyAuthority == ([32]byte{}) {
		return nil, identity.InvalidInputError{Field: "platform_catalog_service"}
	}
	return &PlatformCatalogService{pool: pool, domain: domain, config: c}, nil
}

// PlatformStatementCreateRequest creates one permission statement. The
// statement's PermissionID must be empty: the owner assigns the stable
// statement ID, derived from the original command, so a same-key retry
// returns the same ID.
type PlatformStatementCreateRequest struct {
	IdempotencyKey authorization.IdempotencyKey
	Actor          authorization.Subject
	Statement      authorization.PermissionStatement
}

// PlatformStatementCreateResult is the created statement at version 1 and
// the catalog policy version its command committed.
type PlatformStatementCreateResult struct {
	Statement     authorization.VersionedPermissionStatement
	PolicyVersion authorization.Revision
}

// PlatformStatementUpdateRequest replaces one statement's complete body.
// Replacement.PermissionID must be empty or equal StatementID.
// ExpectedVersion fences the statement's current version: a stale one is
// ConflictError.
type PlatformStatementUpdateRequest struct {
	IdempotencyKey  authorization.IdempotencyKey
	Actor           authorization.Subject
	StatementID     authorization.StatementID
	ExpectedVersion uint64
	Replacement     authorization.PermissionStatement
}

// PlatformStatementUpdateResult is the replaced statement, the roles that
// bind it at the committed policy version, sorted, and that version.
type PlatformStatementUpdateResult struct {
	Statement     authorization.VersionedPermissionStatement
	AffectedRoles []authorization.RoleID
	PolicyVersion authorization.Revision
}

// CreatePermissionStatement creates one statement. A policy denial, or an
// actor that is not an active control-plane user, is ForbiddenError; a
// catalog that moved since the decision, or is full, is ConflictError.
//
// The decision's resource ID is the derived statement ID, which the caller
// cannot know in advance, so grants for create must be type-level: a
// statement on resource type identity.platform with no resource ID.
func (s *PlatformCatalogService) CreatePermissionStatement(ctx context.Context, r PlatformStatementCreateRequest) (PlatformStatementCreateResult, error) {
	if s == nil || ctx == nil || r.Statement.PermissionID != "" {
		return PlatformStatementCreateResult{}, identity.InvalidInputError{Field: "platform_statement_create"}
	}
	p := &platformStatementPhase{service: s, action: platformStatementCreateAction, key: r.IdempotencyKey, actorSubject: r.Actor, body: r.Statement.Clone()}
	out, err := s.statement(ctx, p)
	if err != nil {
		return PlatformStatementCreateResult{}, err
	}
	return PlatformStatementCreateResult{Statement: out.Statement, PolicyVersion: out.PolicyVersion}, nil
}

// UpdatePermissionStatement replaces one statement's body. A built-in
// statement is ForbiddenError, an unknown one InvalidInputError, and a
// retiring one or a stale ExpectedVersion ConflictError.
func (s *PlatformCatalogService) UpdatePermissionStatement(ctx context.Context, r PlatformStatementUpdateRequest) (PlatformStatementUpdateResult, error) {
	if s == nil || ctx == nil || r.ExpectedVersion == 0 || r.ExpectedVersion >= math.MaxInt64 {
		return PlatformStatementUpdateResult{}, identity.InvalidInputError{Field: "platform_statement_update"}
	}
	if _, err := authorization.NewStatementID(string(r.StatementID)); err != nil || (r.Replacement.PermissionID != "" && string(r.Replacement.PermissionID) != string(r.StatementID)) {
		return PlatformStatementUpdateResult{}, identity.InvalidInputError{Field: "platform_statement_update"}
	}
	p := &platformStatementPhase{service: s, action: platformStatementUpdateAction, key: r.IdempotencyKey, actorSubject: r.Actor, id: r.StatementID, expected: r.ExpectedVersion, body: r.Replacement.Clone()}
	return s.statement(ctx, p)
}

func (s *PlatformCatalogService) statement(ctx context.Context, p *platformStatementPhase) (PlatformStatementUpdateResult, error) {
	var zero PlatformStatementUpdateResult
	if p.actorSubject.Kind != authorization.SubjectUser || !adminDirectoryID(string(p.actorSubject.ID)) {
		return zero, identity.InvalidInputError{Field: "platform_actor"}
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	p.actor = identity.UserID(p.actorSubject.ID)
	id, err := s.commandID(p)
	if err != nil {
		return zero, err
	}
	if p.action == platformStatementCreateAction {
		p.id = platformStatementID(s.config.Catalog.c.GlobalAuthorityID, id)
	}
	p.body.PermissionID = authorization.PermissionID(p.id)
	if p.wire, err = encodePlatformStatement(p.body); err != nil || len(p.wire) > platformStatementMaxBody {
		return zero, identity.InvalidInputError{Field: "permission_statement"}
	}
	rev, err := s.config.Catalog.CurrentRevision(bounded)
	if err != nil || rev == 0 {
		return zero, platformFailure(bounded, identity.UnavailableError{})
	}
	p.revision = rev
	// The actor's authority is read before the decision, so the lock-time
	// comparison in Work fences everything the decision relied on.
	actorVersion, actorStatus, err := s.readActor(bounded, p.actor)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && actorStatus != string(identity.StatusActive) {
		s.logDenial(bounded, id, p, "inactive_actor")
		return zero, identity.ForbiddenError{}
	}
	if err != nil {
		return zero, platformFailure(bounded, err)
	}
	p.actorVersion = actorVersion
	allowed, err := s.decide(bounded, rev, p.actorSubject, p.action, p.id)
	if err != nil {
		return zero, platformFailure(bounded, err)
	}
	if !allowed {
		s.logDenial(bounded, id, p, "policy")
		return zero, identity.ForbiddenError{}
	}
	bodyDigest := sha256.Sum256(p.wire)
	p.binding = identity.CommandBinding{CommandID: id, TenantID: s.config.ControlPlaneTenantID, UserID: p.actor, ActorID: identity.ActorID(p.actor), ActorKind: authzv3.SubjectUser, OperationID: p.action, PolicyID: s.config.PolicyID, PolicyVersion: uint64(rev), SchemaID: p.operation().SchemaID, SchemaVersion: 1, CorrelationID: string(id), RecordID: string(p.id)}
	fields := []identity.FeatureField{
		{Name: "platform.statement.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.id)}},
		// The body can exceed a feature field's 8 KiB, so the intent binds
		// its digest; the phase keeps the body and the result is checked
		// against it.
		{Name: "platform.statement.body-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bodyDigest[:]}},
		{Name: "platform.statement.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.expected}},
		// The policy version is frozen into the intent: a retry of the same
		// key replays this command at this version.
		{Name: "platform.catalog.policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(rev)}},
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: p.operation(), Fields: fields})
	if err != nil {
		return zero, identity.InvalidInputError{Field: "platform_statement_command"}
	}
	return s.execute(bounded, p)
}

// platformStatementID derives a created statement's canonical ID from its
// original command. It is domain separated from the built-in statement IDs.
func platformStatementID(global string, command identity.CommandID) authorization.StatementID {
	sum := sha256.Sum256([]byte("identity.platform.statement-id.v1\x00" + global + "\x00" + string(command)))
	return authorization.StatementID(base64.RawURLEncoding.EncodeToString(sum[:16]))
}

// commandID derives the original command from the request key, so a retry
// with the same key reaches the same journal entry and intent fingerprint.
func (s *PlatformCatalogService) commandID(p *platformStatementPhase) (identity.CommandID, error) {
	digest, err := p.key.Digest(s.config.KeyAuthority[:])
	if err != nil {
		return "", identity.InvalidInputError{Field: "platform_idempotency_key"}
	}
	mac := hmac.New(sha256.New, s.config.KeyAuthority[:])
	_, _ = mac.Write([]byte(p.action + ".command.v1\x00"))
	for _, part := range []string{s.config.Catalog.c.GlobalAuthorityID, string(s.config.ControlPlaneTenantID), string(p.actor), string(p.id)} {
		_, _ = mac.Write([]byte(strconv.Itoa(len(part))))
		_, _ = mac.Write([]byte{0})
		_, _ = mac.Write([]byte(part))
	}
	_, _ = mac.Write(digest[:])
	raw := mac.Sum(nil)[:16]
	raw[0] |= 1 // never the reserved all-zero command
	return identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
}

func (s *PlatformCatalogService) decide(ctx context.Context, rev authorization.Revision, actor authorization.Subject, action string, id authorization.StatementID) (bool, error) {
	d, err := s.config.Policy.Decide(ctx, authorization.DecisionContext{PolicyRevision: rev, Request: authorization.Request{
		Subject: actor, Action: authorization.Action(action), Tenant: authorization.TenantID(s.config.ControlPlaneTenantID),
		Resource:    authorization.Resource{Type: platformResourceType, ID: authorization.ResourceID(id)},
		Environment: authorization.Environment{Time: s.config.Clock.Now()},
	}})
	if err != nil || d.Revision != rev {
		return false, identity.UnavailableError{}
	}
	return d.Outcome == authorization.Allow, nil
}

// ErrPlatformCatalogMoved marks a platform catalog command refused because the
// policy version it was decided at is no longer current. The error is also an
// identity.ConflictError, so callers that do not distinguish it map it to 409.
var ErrPlatformCatalogMoved = errors.New("identity: platform catalog policy version moved")

// ErrPlatformActorMoved marks a platform catalog command refused because the
// actor's authority version moved after the decision, for example by a role
// change. It is also an identity.ConflictError.
var ErrPlatformActorMoved = errors.New("identity: platform actor authority moved")

type platformMovedError struct {
	conflict identity.ConflictError
	cause    error
}

func (e platformMovedError) Error() string   { return e.cause.Error() }
func (e platformMovedError) Unwrap() []error { return []error{e.conflict, e.cause} }

func platformFailure(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.As(err, new(identity.ConflictError)):
		return identity.ConflictError{}
	case errors.As(err, new(identity.ForbiddenError)):
		return identity.ForbiddenError{}
	case errors.As(err, new(identity.InvalidInputError)):
		return identity.InvalidInputError{Field: "platform_statement"}
	default:
		return identity.UnavailableError{}
	}
}

// readActor reads the actor's control-plane authority version and status.
func (s *PlatformCatalogService) readActor(ctx context.Context, user identity.UserID) (uint64, string, error) {
	var version, status string
	if err := s.pool.Raw().QueryRow(ctx, `SELECT authority_version::text,status FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(s.config.ControlPlaneTenantID), string(user)).Scan(&version, &status); err != nil {
		return 0, "", err
	}
	parsed, err := strconv.ParseUint(version, 10, 64)
	if err != nil || parsed == 0 {
		return 0, "", identity.UnavailableError{}
	}
	return parsed, status, nil
}

// readStatement reads one current statement outside Work, for preflight.
func (s *PlatformCatalogService) readStatement(ctx context.Context, id authorization.StatementID) (version uint64, builtin, retiring, found bool, err error) {
	var v int64
	err = s.pool.Raw().QueryRow(ctx, `SELECT version,builtin,retiring FROM identity.platform_statements WHERE global_authority_id=$1 AND statement_id=$2`, s.config.Catalog.c.GlobalAuthorityID, string(id)).Scan(&v, &builtin, &retiring)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, false, false, nil
	}
	if err != nil || v < 1 {
		return 0, false, false, false, identity.UnavailableError{}
	}
	return uint64(v), builtin, retiring, true, nil
}

func (s *PlatformCatalogService) recoveryScope(p *platformStatementPhase, receipts *CommandQueryPolicy) (identity.RecoveryQuery, authzv3.DecisionContext) {
	b := p.binding
	caller := authzv3.DecisionContext{PolicyRevision: authzv3.Revision(receipts.PolicyVersion), CorrelationID: string(b.CommandID), Request: authzv3.Request{Subject: authzv3.Subject{Kind: authzv3.SubjectUser, ID: authzv3.SubjectID(p.actor)}, Action: authzv3.Action(p.action), Tenant: authzv3.TenantID(s.config.ControlPlaneTenantID), Resource: authzv3.Resource{Type: platformResourceType, ID: authzv3.ResourceID(p.id)}}}
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}, caller
}

func (s *PlatformCatalogService) execute(ctx context.Context, p *platformStatementPhase) (PlatformStatementUpdateResult, error) {
	var zero PlatformStatementUpdateResult
	registry, err := NewContributorRegistry([]Contributor{s.domain, p, s.config.Audit, s.config.Lifecycle})
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	coordinator, err := NewCoordinator(s.pool, registry, s.config.Coordinator)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	query, caller := s.recoveryScope(p, s.config.Coordinator.AdmissionPolicy)
	admission, err := coordinator.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return s.terminal(ctx, p, admission.Record, err)
	}
	if !admission.Absent {
		return s.recover(ctx, p, coordinator, admission.Record)
	}
	if p.action == platformStatementUpdateAction {
		version, builtin, retiring, found, err := s.readStatement(ctx, p.id)
		switch {
		case err != nil:
			return zero, platformFailure(ctx, err)
		case !found:
			return zero, identity.InvalidInputError{Field: "statement_id"}
		case builtin:
			s.logDenial(ctx, p.binding.CommandID, p, "builtin")
			return zero, identity.ForbiddenError{}
		case retiring || version != p.expected:
			return zero, identity.ConflictError{}
		}
	}
	//glippy:ignore callee-drops-context -- This closed kernel mutation selects only the synchronous in-memory codec, never the OAuth callback codecs; reservation retains the bounded caller context.
	plan, err := p.plan(coordinator, registry)
	if err != nil {
		return zero, identity.UnavailableError{}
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
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	if err != nil || reservation == (Reservation{}) {
		return zero, platformFailure(ctx, err)
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
	defer func() { _, _ = coordinator.Abort(work, identity.UnavailableError{}) }()
	provisional, err := coordinator.ApplyFeature(ctx, work, p.command)
	if err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		result, err = coordinator.Abort(work, err)
		return s.outcome(ctx, p, result, err)
	}
	//glippy:ignore callee-drops-context -- Commit uses the original execution deadline; only failure rollback uses Abort's bounded detached cleanup.
	result, err = coordinator.Commit(work, provisional)
	return s.outcome(ctx, p, result, err)
}

func (s *PlatformCatalogService) outcome(ctx context.Context, p *platformStatementPhase, result identity.CommandResult, err error) (PlatformStatementUpdateResult, error) {
	var zero PlatformStatementUpdateResult
	if p.denied || errors.As(err, new(identity.ForbiddenError)) {
		// An in-Work denial terminalizes the original command; a same-key
		// retry recovers it as the same ForbiddenError.
		return zero, identity.ForbiddenError{}
	}
	var typed TypedFeatureFailureError
	if errors.As(err, &typed) && typed.Code == FeatureFailurePlatformCatalogMoved {
		return zero, platformMovedError{conflict: identity.ConflictError{CommandID: p.binding.CommandID}, cause: ErrPlatformCatalogMoved}
	}
	if errors.As(err, &typed) && typed.Code == FeatureFailurePlatformActorMoved {
		return zero, platformMovedError{conflict: identity.ConflictError{CommandID: p.binding.CommandID}, cause: ErrPlatformActorMoved}
	}
	if result.Outcome == identity.CommitOutcomeConflict || errors.As(err, new(identity.ConflictError)) {
		return zero, identity.ConflictError{CommandID: p.binding.CommandID}
	}
	if result.Outcome == identity.CommitOutcomeNotCommitted && err == nil {
		return zero, identity.UnavailableError{}
	}
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding != p.binding || result.Feature == nil || result.Feature.Operation != p.operation() || result.Feature.BeforeVersion != p.expected || result.Feature.AfterVersion != p.expected+1 {
		if errors.As(err, new(identity.NotCommittedError)) {
			return zero, platformFailure(ctx, err)
		}
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	return s.committed(ctx, p)
}

// committed returns the original command's result from the history rows it
// wrote, never from a later catalog state.
func (s *PlatformCatalogService) committed(ctx context.Context, p *platformStatementPhase) (PlatformStatementUpdateResult, error) {
	var zero PlatformStatementUpdateResult
	global := s.config.Catalog.c.GlobalAuthorityID
	var policy, version int64
	var body []byte
	err := s.pool.Raw().QueryRow(ctx, `SELECT v.policy_version,s.version,s.body FROM identity.platform_policy_versions v JOIN identity.platform_statement_versions s ON s.global_authority_id=v.global_authority_id AND s.policy_version=v.policy_version WHERE v.global_authority_id=$1 AND v.command_id=$2 AND s.statement_id=$3`, global, string(p.binding.CommandID), string(p.id)).Scan(&policy, &version, &body)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	statement, err := decodePlatformStatement(body)
	if err != nil || policy < 2 || uint64(version) != p.expected+1 || !slices.Equal(body, p.wire) {
		return zero, identity.ConflictError{CommandID: p.binding.CommandID}
	}
	out := PlatformStatementUpdateResult{Statement: authorization.VersionedPermissionStatement{StatementID: p.id, Statement: statement, Version: uint64(version)}, PolicyVersion: authorization.Revision(policy), AffectedRoles: []authorization.RoleID{}}
	if out.Statement.Validate() != nil {
		return zero, identity.UnavailableError{}
	}
	if p.action == platformStatementUpdateAction {
		if out.AffectedRoles, err = s.rolesBindingAt(ctx, p.id, out.PolicyVersion); err != nil {
			return zero, identity.UnavailableError{}
		}
	}
	return out, nil
}

// rolesBindingAt returns, sorted, the roles whose latest version at or before
// policy binds id. Tombstoned roles carry no statement list and never match.
func (s *PlatformCatalogService) rolesBindingAt(ctx context.Context, id authorization.StatementID, policy authorization.Revision) ([]authorization.RoleID, error) {
	rows, err := s.pool.Raw().Query(ctx, `SELECT r.role_id FROM (SELECT DISTINCT ON (role_id) role_id,statement_ids FROM identity.platform_role_versions WHERE global_authority_id=$1 AND policy_version<=$2 ORDER BY role_id,version DESC) r WHERE r.statement_ids @> jsonb_build_array($3::text) LIMIT 257`, s.config.Catalog.c.GlobalAuthorityID, int64(policy), string(id))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []authorization.RoleID{}
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return nil, err
		}
		out = append(out, authorization.RoleID(role))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > PlatformCatalogMaxRoles {
		return nil, identity.UnavailableError{}
	}
	slices.Sort(out)
	return out, nil
}

// adopt binds p to the original command a retry observed. A retry may arrive
// after the catalog advanced, including by this command itself: it replays
// the original command at the policy version bound into it, and every other
// binding field must match exactly.
func (p *platformStatementPhase) adopt(record CommandRecord) bool {
	original := record.Binding
	original.PolicyVersion = p.binding.PolicyVersion
	if record.Feature == nil || *record.Feature != p.operation() || original != p.binding || record.Binding.PolicyVersion == 0 {
		return false
	}
	p.binding, p.revision = record.Binding, authorization.Revision(record.Binding.PolicyVersion)
	return true
}

func (s *PlatformCatalogService) terminal(ctx context.Context, p *platformStatementPhase, record CommandRecord, err error) (PlatformStatementUpdateResult, error) {
	if record.Binding.CommandID != p.binding.CommandID || record.Outcome != identity.CommitOutcomeNotCommitted {
		return PlatformStatementUpdateResult{}, platformFailure(ctx, err)
	}
	if !p.adopt(record) {
		return PlatformStatementUpdateResult{}, identity.ConflictError{CommandID: p.binding.CommandID}
	}
	return s.outcome(ctx, p, identity.CommandResult{Binding: record.Binding, Outcome: record.Outcome}, err)
}

func (s *PlatformCatalogService) recover(ctx context.Context, p *platformStatementPhase, c *Coordinator, record CommandRecord) (PlatformStatementUpdateResult, error) {
	if !p.adopt(record) {
		return PlatformStatementUpdateResult{}, identity.ConflictError{CommandID: p.binding.CommandID}
	}
	q, caller := s.recoveryScope(p, s.config.Coordinator.QueryPolicy)
	recovered, err := c.RecoverFeatureCommand(ctx, q, caller)
	if recovered.Outcome == identity.CommitOutcomeCommitted && err == nil {
		return s.committed(ctx, p)
	}
	return s.outcome(ctx, p, recovered, err)
}

// logDenial records a denial refused before reservation. It names the
// command, actor, action and statement; it carries no statement body and no
// request key.
func (s *PlatformCatalogService) logDenial(ctx context.Context, id identity.CommandID, p *platformStatementPhase, reason string) {
	s.config.SecurityLog.LogAttrs(ctx, slog.LevelWarn, p.action+".denied",
		slog.String("event", p.action+".denied"),
		slog.String("reason", reason),
		slog.String("command_id", string(id)),
		slog.String("tenant_id", string(s.config.ControlPlaneTenantID)),
		slog.String("actor_id", string(p.actor)),
		slog.String("statement_id", string(p.id)),
		slog.Uint64("policy_version", uint64(p.revision)),
	)
}

type platformStatementPhase struct {
	service      *PlatformCatalogService
	action       string
	key          authorization.IdempotencyKey
	actorSubject authorization.Subject
	actor        identity.UserID
	// actorVersion is the actor's authority version the preflight read.
	actorVersion uint64
	id           authorization.StatementID
	// expected is the statement's current version: 0 for a create.
	expected uint64
	body     authorization.PermissionStatement
	wire     []byte
	revision authorization.Revision
	binding  identity.CommandBinding
	command  identity.Command
	denied   bool
}

func (p *platformStatementPhase) operation() identity.FeatureOperation {
	return platformStatementOperation(p.action)
}

func (p *platformStatementPhase) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/authorization/postgres", ContractID: p.action, Version: 1}
}

func (p *platformStatementPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation()}
}

func (p *platformStatementPhase) lifecycle() LifecyclePlan {
	return LifecyclePlan{EventType: platformStatementEvent(p.action), BeforeVersion: p.expected, AfterVersion: p.expected + 1}
}

func (p *platformStatementPhase) ValidateFeatureCommand(command identity.Command, plan CommandPlan) error {
	invalid := identity.InvalidInputError{Field: "platform_statement_command"}
	if p == nil || p.service == nil || command != p.command {
		return invalid
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != p.binding || spec.Operation != p.operation() || p.expected >= math.MaxInt64 {
		return invalid
	}
	feature := FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}
	lifecycle := p.lifecycle()
	if plan.SubjectType != platformStatementRecord || plan.Feature == nil || *plan.Feature != feature || plan.Lifecycle == nil || *plan.Lifecycle != lifecycle || len(plan.Audits) != 1 {
		return invalid
	}
	if a := plan.Audits[0]; a.EventType != p.action || a.RetentionClass != "protected" || a.RetentionPolicyVersion != p.service.config.AuditRetentionVersion {
		return invalid
	}
	return nil
}

func (p *platformStatementPhase) plan(c *Coordinator, registry *ContributorRegistry) (CommandPlan, error) {
	b := p.binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return CommandPlan{}, err
	}
	digest := sha256.Sum256(p.wire)
	record, err := builder.Build(audit.RecordInput{OccurredAt: p.service.config.Clock.Now().UTC().Truncate(time.Microsecond), Action: p.action, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed", Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: platformStatementRecord, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": platformStatementRecord, "aggregate.before_version": strconv.FormatUint(p.expected, 10), "aggregate.after_version": strconv.FormatUint(p.expected+1, 10), "retention.class": "protected",
		"platform.global_authority_id": p.service.config.Catalog.c.GlobalAuthorityID, "platform.statement.body_digest": base64.RawURLEncoding.EncodeToString(digest[:])}})
	if err != nil {
		return CommandPlan{}, err
	}
	bindingDigest, err := FeatureAuditBindingDigest(b, p.operation(), platformStatementRecord, record)
	if err != nil {
		return CommandPlan{}, err
	}
	lifecycle := p.lifecycle()
	return c.PrepareCommandPlan(b, p.command, CommandPlan{Contributors: registry.Descriptors(), SubjectType: platformStatementRecord, Feature: &FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}, Lifecycle: &lifecycle, Audits: []AuditPlan{{EventType: p.action, SchemaVersion: 1, BindingDigest: bindingDigest, RetentionClass: "protected", RetentionPolicyVersion: p.service.config.AuditRetentionVersion, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
}

func (p *platformStatementPhase) check(ctx context.Context, w Work, command identity.Command, applying bool) error {
	b, feature, _, err := w.FeatureScope(p)
	if err != nil || command != p.command || b != p.binding || feature.Operation != p.operation() {
		return identity.ForbiddenError{}
	}
	if applying {
		return w.RequireFeatureCommand(ctx, p, command)
	}
	return nil
}

// lockActor locks the actor's control-plane user row FOR SHARE.
func (p *platformStatementPhase) lockActor(ctx context.Context, w Work) (uint64, string, error) {
	rows, err := w.Query(ctx, `SELECT authority_version::text,status FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR SHARE`, string(p.service.config.ControlPlaneTenantID), string(p.actor))
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, "", err
		}
		return 0, "", nil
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

// ApplyFeature locks the catalog revision FOR UPDATE, then the actor's user
// row, rechecks the bound policy version, the actor and the statement's
// expected version under those locks, and writes the statement, its history
// row and the catalog's next policy version.
func (p *platformStatementPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := p.check(ctx, w, command, true); err != nil {
		return identity.FeatureReceipt{}, err
	}
	catalog := p.service.config.Catalog
	global := catalog.c.GlobalAuthorityID
	// The catalog revision is locked before any user row, the same order an
	// admin role set takes, so the two cannot deadlock.
	// Moved refusals are journaled with a finite code, so a same-key retry
	// recovers the same distinct conflict.
	switch err := catalog.lockRevision(ctx, w, p.revision, true); {
	case errors.Is(err, authorization.ErrRevisionConflict):
		return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, FeatureFailurePlatformCatalogMoved)
	case err != nil:
		return identity.FeatureReceipt{}, err
	}
	version, status, err := p.lockActor(ctx, w)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if version == 0 || status != string(identity.StatusActive) {
		p.denied = true
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if version != p.actorVersion {
		return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, FeatureFailurePlatformActorMoved)
	}
	state, err := loadPlatformCatalogState(ctx, w, global)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	current, _, found := state.statement(p.id)
	next := platformCatalogStatement{ID: p.id, Version: p.expected + 1, Body: p.wire}
	if p.action == platformStatementCreateAction {
		if found || len(state.statements) >= PlatformCatalogMaxStatements {
			return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
		}
	} else {
		if !found || state.builtin[p.id] || current.Retiring {
			return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
		}
		existing, err := decodePlatformStatement(current.Body)
		if err != nil {
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		versioned := authorization.VersionedPermissionStatement{StatementID: p.id, Statement: existing, Version: current.Version}
		if _, err := versioned.Replace(p.expected, p.body, p.expected+1); errors.Is(err, authorization.ErrRevisionConflict) {
			return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
		} else if err != nil {
			return identity.FeatureReceipt{}, identity.InvalidInputError{Field: "permission_statement"}
		}
	}
	to, err := advancePlatformCatalog(ctx, w, global, p.revision, p.binding.CommandID, state.withStatement(next))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.action == platformStatementCreateAction {
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_statements(global_authority_id,statement_id,version,body,builtin,retiring) VALUES($1,$2,1,$3,false,false)`, global, string(p.id), p.wire); err != nil {
			return identity.FeatureReceipt{}, err
		}
	} else {
		count, err := w.Exec(ctx, `UPDATE identity.platform_statements SET version=$3,body=$4 WHERE global_authority_id=$1 AND statement_id=$2 AND version=$5 AND NOT builtin AND NOT retiring`, global, string(p.id), int64(p.expected+1), p.wire, int64(p.expected))
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if count != 1 {
			return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
		}
	}
	if _, err := w.Exec(ctx, `INSERT INTO identity.platform_statement_versions(global_authority_id,statement_id,version,policy_version,body,retiring) VALUES($1,$2,$3,$4,$5,false)`, global, string(p.id), int64(p.expected+1), int64(to), p.wire); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: p.expected, AfterVersion: p.expected + 1}, nil
}

func (p *platformStatementPhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	return p.check(ctx, w, command, false)
}

func (p *platformStatementPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	b, feature, _, err := w.FeatureScope(p)
	if err != nil || feature.Operation != p.operation() {
		return RecoveryUnknown, identity.InvalidInputError{Field: "platform_statement_recovery"}
	}
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity.platform_policy_versions WHERE global_authority_id=$1 AND command_id=$2)`, p.service.config.Catalog.c.GlobalAuthorityID, string(b.CommandID))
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
