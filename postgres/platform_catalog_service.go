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

// platformResourceType is the policy resource every platform catalog action
// is decided on; the built-in statements grant it.
const platformResourceType = "identity.platform"

func platformOperation(action string) identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/authorization", OperationID: action, SchemaID: action + ".native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// platformCatalogOperation reports the platform catalog commands, whose
// receipts are authorized on the identity.platform resource and the command's
// RecordID (a statement ID, or a role's key), not on the actor's user
// resource.
func platformCatalogOperation(id string) bool {
	return platformSubject(id) != ""
}

// platformSubject is the kernel plan and audit subject type of a platform
// catalog action, or empty for any other operation.
func platformSubject(action string) string {
	switch action {
	case platformStatementCreateAction, platformStatementUpdateAction:
		return platformStatementRecord
	case platformRoleCreateAction, platformRoleUpdateAction:
		return platformRoleRecord
	case platformStatementDeleteAction:
		return platformStatementRecord
	case platformRoleDeleteAction:
		return platformRoleRecord

	case platformInitializeAction:
		return platformCatalogRecord
	case platformBootstrapAction:
		return platformBootstrapRecord
	case platformBuiltinUpgradeAction:
		return platformBuiltinUpgradeRecord
	}
	return ""
}

func platformEvent(action string) string {
	switch action {
	case platformStatementCreateAction:
		return "identity.platform.permission_statement.created.v1"
	case platformStatementUpdateAction:
		return "identity.platform.permission_statement.updated.v1"
	case platformRoleCreateAction:
		return "identity.platform.role.created.v1"
	}
	return "identity.platform.role.updated.v1"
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

// PlatformAdmission rechecks, inside a platform command's Work and before any
// catalog or user lock, that the caller's administrator session custody is
// still the one the transport admitted, for example the session store's
// stored session and synchronizer recheck. It must read only through w. A
// definite refusal is identity.ForbiddenError, journaled so a same-key retry
// returns ErrPlatformSessionRefused again; any other error aborts as an
// outage.
type PlatformAdmission func(context.Context, Work) error

// ErrPlatformSessionRefused marks a platform command whose PlatformAdmission
// refused the caller's session inside the Work. It is also an
// identity.ForbiddenError.
var ErrPlatformSessionRefused = errors.New("identity: platform administrator session refused")

type platformSessionRefusedError struct{}

func (platformSessionRefusedError) Error() string { return ErrPlatformSessionRefused.Error() }
func (platformSessionRefusedError) Unwrap() []error {
	return []error{identity.ForbiddenError{}, ErrPlatformSessionRefused}
}

// runPlatformAdmission runs admit for contributor's command; a definite
// refusal is journaled with its finite code.
func runPlatformAdmission(ctx context.Context, w Work, contributor FeatureExecutionContributor, command identity.Command, admit PlatformAdmission) error {
	if admit == nil {
		return nil
	}
	err := admit(ctx, w)
	if errors.As(err, new(identity.ForbiddenError)) {
		return w.DenyFeature(ctx, contributor, command, FeatureFailurePlatformSessionRefused)
	}
	return err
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
		return identity.InvalidInputError{Field: "platform_catalog"}
	default:
		return identity.UnavailableError{}
	}
}

// platformItem is one catalog item kind's part of a platform command: the
// statement or role it creates or replaces.
type platformItem interface {
	// prepare validates the request and binds the item, once the command ID
	// is known; it may set the phase's record, as a statement create does.
	prepare(s *PlatformCatalogService, p *platformPhase, command identity.CommandID) error
	// intent returns the item's fields bound into the command.
	intent(p *platformPhase) []identity.FeatureField
	// audit returns the item's audit attributes; they carry no bodies.
	audit(p *platformPhase) map[string]string
	// preflight checks current state outside Work, before reservation.
	preflight(ctx context.Context, s *PlatformCatalogService, p *platformPhase) error
	// apply validates against the locked current state and returns the next
	// state and the item's writes at the new policy version.
	apply(ctx context.Context, w Work, p *platformPhase, state platformCatalogState) (platformCatalogState, func(ctx context.Context, w Work, to authorization.Revision) error, error)
	// committed reads the original command's result from its history rows.
	committed(ctx context.Context, s *PlatformCatalogService, p *platformPhase) error
}

type platformPhase struct {
	service      *PlatformCatalogService
	action       string
	key          authorization.IdempotencyKey
	actorSubject authorization.Subject
	actor        identity.UserID
	// actorVersion is the actor's authority version read before the decision.
	actorVersion uint64
	// record is the statement or role ID the command changes.
	record string
	// recordKey is the command's RecordID and audit subject ID when record
	// is not audit-safe, as a role ID may not be; empty means record.
	recordKey string
	// expected is the item's current version: 0 for a create.
	expected uint64
	// event overrides the action's lifecycle event, for a delete's steps.
	event string
	item  platformItem
	// admit is the request's session recheck, run first in every Work.
	admit    PlatformAdmission
	revision authorization.Revision
	binding  identity.CommandBinding
	command  identity.Command
	denied   bool
}

// run decides, executes or replays one platform command and leaves its
// committed result in the item.
func (s *PlatformCatalogService) run(ctx context.Context, p *platformPhase) error {
	if p.actorSubject.Kind != authorization.SubjectUser || !adminDirectoryID(string(p.actorSubject.ID)) || p.expected >= math.MaxInt64 {
		return identity.InvalidInputError{Field: "platform_actor"}
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	p.actor = identity.UserID(p.actorSubject.ID)
	id, err := s.commandID(p)
	if err != nil {
		return err
	}
	if err := p.item.prepare(s, p, id); err != nil {
		return err
	}
	if err := s.authorize(bounded, p, id); err != nil {
		return err
	}
	rev := p.revision
	p.binding = identity.CommandBinding{CommandID: id, TenantID: s.config.ControlPlaneTenantID, UserID: p.actor, ActorID: identity.ActorID(p.actor), ActorKind: authzv3.SubjectUser, OperationID: p.action, PolicyID: s.config.PolicyID, PolicyVersion: uint64(rev), SchemaID: p.operation().SchemaID, SchemaVersion: 1, CorrelationID: string(id), RecordID: p.recordID()}
	// The policy version is frozen into the intent: a retry of the same key
	// replays this command at this version.
	fields := append(p.item.intent(p), identity.FeatureField{Name: "platform.catalog.policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(rev)}})
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: p.operation(), Fields: fields})
	if err != nil {
		return identity.InvalidInputError{Field: "platform_command"}
	}
	if err := s.execute(bounded, p); err != nil {
		return err
	}
	return p.item.committed(bounded, s, p)
}

// authorize reads the catalog's current policy version and the actor, then
// decides the action at that version. The actor's authority is read before
// the decision, so the lock-time comparison in Work fences everything the
// decision relied on. id names the command in denial logs; it may be empty.
func (s *PlatformCatalogService) authorize(ctx context.Context, p *platformPhase, id identity.CommandID) error {
	if p.actorSubject.Kind != authorization.SubjectUser || !adminDirectoryID(string(p.actorSubject.ID)) {
		return identity.InvalidInputError{Field: "platform_actor"}
	}
	p.actor = identity.UserID(p.actorSubject.ID)
	rev, err := s.config.Catalog.CurrentRevision(ctx)
	if err != nil || rev == 0 {
		return platformFailure(ctx, identity.UnavailableError{})
	}
	p.revision = rev
	actorVersion, actorStatus, err := s.readActor(ctx, p.actor)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && actorStatus != string(identity.StatusActive) {
		s.logDenial(ctx, id, p, "inactive_actor")
		return identity.ForbiddenError{}
	}
	if err != nil {
		return platformFailure(ctx, err)
	}
	p.actorVersion = actorVersion
	allowed, err := s.decide(ctx, rev, p.actorSubject, p.action, p.record)
	if err != nil {
		return platformFailure(ctx, err)
	}
	if !allowed {
		s.logDenial(ctx, id, p, "policy")
		return identity.ForbiddenError{}
	}
	return nil
}

// commandID derives the original command from the request key, so a retry
// with the same key reaches the same journal entry and intent fingerprint.
func (s *PlatformCatalogService) commandID(p *platformPhase) (identity.CommandID, error) {
	digest, err := p.key.Digest(s.config.KeyAuthority[:])
	if err != nil {
		return "", identity.InvalidInputError{Field: "platform_idempotency_key"}
	}
	mac := hmac.New(sha256.New, s.config.KeyAuthority[:])
	_, _ = mac.Write([]byte(p.action + ".command.v1\x00"))
	for _, part := range []string{s.config.Catalog.c.GlobalAuthorityID, string(s.config.ControlPlaneTenantID), string(p.actor), p.record} {
		_, _ = mac.Write([]byte(strconv.Itoa(len(part))))
		_, _ = mac.Write([]byte{0})
		_, _ = mac.Write([]byte(part))
	}
	_, _ = mac.Write(digest[:])
	raw := mac.Sum(nil)[:16]
	raw[0] |= 1 // never the reserved all-zero command
	return identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
}

func (s *PlatformCatalogService) decide(ctx context.Context, rev authorization.Revision, actor authorization.Subject, action, record string) (bool, error) {
	d, err := s.config.Policy.Decide(ctx, authorization.DecisionContext{PolicyRevision: rev, Request: authorization.Request{
		Subject: actor, Action: authorization.Action(action), Tenant: authorization.TenantID(s.config.ControlPlaneTenantID),
		Resource:    authorization.Resource{Type: platformResourceType, ID: authorization.ResourceID(record)},
		Environment: authorization.Environment{Time: s.config.Clock.Now()},
	}})
	if err != nil || d.Revision != rev {
		return false, identity.UnavailableError{}
	}
	return d.Outcome == authorization.Allow, nil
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

func (s *PlatformCatalogService) recoveryScope(p *platformPhase, receipts *CommandQueryPolicy) (identity.RecoveryQuery, authzv3.DecisionContext) {
	b := p.binding
	caller := authzv3.DecisionContext{PolicyRevision: authzv3.Revision(receipts.PolicyVersion), CorrelationID: string(b.CommandID), Request: authzv3.Request{Subject: authzv3.Subject{Kind: authzv3.SubjectUser, ID: authzv3.SubjectID(p.actor)}, Action: authzv3.Action(p.action), Tenant: authzv3.TenantID(s.config.ControlPlaneTenantID), Resource: authzv3.Resource{Type: platformResourceType, ID: authzv3.ResourceID(p.recordID())}}}
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}, caller
}

// execute returns nil only once the original command is committed and p is
// bound to it.
func (s *PlatformCatalogService) execute(ctx context.Context, p *platformPhase) error {
	registry, err := NewContributorRegistry([]Contributor{s.domain, p, s.config.Audit, s.config.Lifecycle})
	if err != nil {
		return identity.UnavailableError{}
	}
	coordinator, err := NewCoordinator(s.pool, registry, s.config.Coordinator)
	if err != nil {
		return identity.UnavailableError{}
	}
	query, caller := s.recoveryScope(p, s.config.Coordinator.AdmissionPolicy)
	admission, err := coordinator.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return s.terminal(ctx, p, admission.Record, err)
	}
	if !admission.Absent {
		return s.recover(ctx, p, coordinator, admission.Record)
	}
	if err := p.item.preflight(ctx, s, p); err != nil {
		return err
	}
	//glippy:ignore callee-drops-context -- This closed kernel mutation selects only the synchronous in-memory codec, never the OAuth callback codecs; reservation retains the bounded caller context.
	plan, err := p.plan(coordinator, registry)
	if err != nil {
		return identity.UnavailableError{}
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
		return identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	if err != nil || reservation == (Reservation{}) {
		return platformFailure(ctx, err)
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.UnknownCommitError{CommandID: p.binding.CommandID}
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

func (s *PlatformCatalogService) outcome(ctx context.Context, p *platformPhase, result identity.CommandResult, err error) error {
	var typed TypedFeatureFailureError
	if errors.As(err, &typed) && typed.Code == FeatureFailurePlatformSessionRefused {
		return platformSessionRefusedError{}
	}
	if p.denied || errors.As(err, new(identity.ForbiddenError)) {
		// An in-Work denial terminalizes the original command; a same-key
		// retry recovers it as the same ForbiddenError.
		return identity.ForbiddenError{}
	}
	if errors.As(err, &typed) && typed.Code == FeatureFailurePlatformCatalogMoved {
		return platformMovedError{conflict: identity.ConflictError{CommandID: p.binding.CommandID}, cause: ErrPlatformCatalogMoved}
	}
	if errors.As(err, &typed) && typed.Code == FeatureFailurePlatformActorMoved {
		return platformMovedError{conflict: identity.ConflictError{CommandID: p.binding.CommandID}, cause: ErrPlatformActorMoved}
	}
	if result.Outcome == identity.CommitOutcomeConflict || errors.As(err, new(identity.ConflictError)) {
		return identity.ConflictError{CommandID: p.binding.CommandID}
	}
	// A definite not-committed result is a retryable outage: Abort journaled
	// the failure, so a same-key retry reads the same terminal result. Only a
	// result that is not definite is an unknown commit.
	if result.Outcome == identity.CommitOutcomeNotCommitted && (err == nil || errors.As(err, new(identity.UnavailableError))) {
		return identity.UnavailableError{}
	}
	// A journaled cancellation is a definite abort too. A deadline that
	// passes inside the Work leaves the command pending instead, so it
	// reaches the unknown commit below.
	if result.Outcome == identity.CommitOutcomeNotCommitted && errors.As(err, new(identity.CancelledError)) {
		return identity.CancelledError{}
	}
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding != p.binding || result.Feature == nil || result.Feature.Operation != p.operation() || result.Feature.BeforeVersion != p.expected || result.Feature.AfterVersion != p.expected+1 {
		if errors.As(err, new(identity.NotCommittedError)) {
			return platformFailure(ctx, err)
		}
		return identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	return nil
}

// adopt binds p to the original command a retry observed. A retry may arrive
// after the catalog advanced, including by this command itself: it replays
// the original command at the policy version bound into it, and every other
// binding field must match exactly.
func (p *platformPhase) adopt(record CommandRecord) bool {
	original := record.Binding
	original.PolicyVersion = p.binding.PolicyVersion
	if record.Feature == nil || *record.Feature != p.operation() || original != p.binding || record.Binding.PolicyVersion == 0 {
		return false
	}
	p.binding, p.revision = record.Binding, authorization.Revision(record.Binding.PolicyVersion)
	return true
}

func (s *PlatformCatalogService) terminal(ctx context.Context, p *platformPhase, record CommandRecord, err error) error {
	if record.Binding.CommandID != p.binding.CommandID || record.Outcome != identity.CommitOutcomeNotCommitted {
		return platformFailure(ctx, err)
	}
	if !p.adopt(record) {
		return identity.ConflictError{CommandID: p.binding.CommandID}
	}
	return s.outcome(ctx, p, identity.CommandResult{Binding: record.Binding, Outcome: record.Outcome}, err)
}

func (s *PlatformCatalogService) recover(ctx context.Context, p *platformPhase, c *Coordinator, record CommandRecord) error {
	if !p.adopt(record) {
		return identity.ConflictError{CommandID: p.binding.CommandID}
	}
	q, caller := s.recoveryScope(p, s.config.Coordinator.QueryPolicy)
	recovered, err := c.RecoverFeatureCommand(ctx, q, caller)
	if recovered.Outcome == identity.CommitOutcomeCommitted && err == nil {
		return nil
	}
	return s.outcome(ctx, p, recovered, err)
}

// logDenial records a denial refused before reservation. It names the
// command, actor, action and catalog item; it carries no item body and no
// request key.
func (s *PlatformCatalogService) logDenial(ctx context.Context, id identity.CommandID, p *platformPhase, reason string) {
	s.config.SecurityLog.LogAttrs(ctx, slog.LevelWarn, p.action+".denied",
		slog.String("event", p.action+".denied"),
		slog.String("reason", reason),
		slog.String("command_id", string(id)),
		slog.String("tenant_id", string(s.config.ControlPlaneTenantID)),
		slog.String("actor_id", string(p.actor)),
		slog.String("subject_type", platformSubject(p.action)),
		slog.String("record_id", p.record),
		slog.Uint64("policy_version", uint64(p.revision)),
	)
}

// recordID is the command's RecordID: the receipt resource ID and the audit
// subject ID.
func (p *platformPhase) recordID() string {
	if p.recordKey != "" {
		return p.recordKey
	}
	return p.record
}

func (p *platformPhase) operation() identity.FeatureOperation {
	return platformOperation(p.action)
}

func (p *platformPhase) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/authorization/postgres", ContractID: p.action, Version: 1}
}

func (p *platformPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation()}
}

func (p *platformPhase) lifecycle() LifecyclePlan {
	event := p.event
	if event == "" {
		event = platformEvent(p.action)
	}
	return LifecyclePlan{EventType: event, BeforeVersion: p.expected, AfterVersion: p.expected + 1}
}

func (p *platformPhase) ValidateFeatureCommand(command identity.Command, plan CommandPlan) error {
	invalid := identity.InvalidInputError{Field: "platform_command"}
	if p == nil || p.service == nil || command != p.command {
		return invalid
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != p.binding || spec.Operation != p.operation() || p.expected >= math.MaxInt64 {
		return invalid
	}
	feature := FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}
	lifecycle := p.lifecycle()
	if plan.SubjectType != platformSubject(p.action) || plan.Feature == nil || *plan.Feature != feature || plan.Lifecycle == nil || *plan.Lifecycle != lifecycle || len(plan.Audits) != 1 {
		return invalid
	}
	if a := plan.Audits[0]; a.EventType != p.action || a.RetentionClass != "protected" || a.RetentionPolicyVersion != p.service.config.AuditRetentionVersion {
		return invalid
	}
	return nil
}

func (p *platformPhase) plan(c *Coordinator, registry *ContributorRegistry) (CommandPlan, error) {
	b := p.binding
	subject := platformSubject(p.action)
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return CommandPlan{}, err
	}
	attributes := map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": subject, "aggregate.before_version": strconv.FormatUint(p.expected, 10), "aggregate.after_version": strconv.FormatUint(p.expected+1, 10), "retention.class": "protected", "platform.global_authority_id": p.service.config.Catalog.c.GlobalAuthorityID}
	for name, value := range p.item.audit(p) {
		attributes[name] = value
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: p.service.config.Clock.Now().UTC().Truncate(time.Microsecond), Action: p.action, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed", Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: subject, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: attributes})
	if err != nil {
		return CommandPlan{}, err
	}
	bindingDigest, err := FeatureAuditBindingDigest(b, p.operation(), subject, record)
	if err != nil {
		return CommandPlan{}, err
	}
	lifecycle := p.lifecycle()
	return c.PrepareCommandPlan(b, p.command, CommandPlan{Contributors: registry.Descriptors(), SubjectType: subject, Feature: &FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}, Lifecycle: &lifecycle, Audits: []AuditPlan{{EventType: p.action, SchemaVersion: 1, BindingDigest: bindingDigest, RetentionClass: "protected", RetentionPolicyVersion: p.service.config.AuditRetentionVersion, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
}

func (p *platformPhase) check(ctx context.Context, w Work, command identity.Command, applying bool) error {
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
func (p *platformPhase) lockActor(ctx context.Context, w Work) (uint64, string, error) {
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
// row, rechecks the bound policy version and the actor under those locks,
// lets the item validate against the whole current catalog, and writes the
// catalog's next policy version and the item's rows.
func (p *platformPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := p.check(ctx, w, command, true); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := runPlatformAdmission(ctx, w, p, command, p.admit); err != nil {
		return identity.FeatureReceipt{}, err
	}
	catalog := p.service.config.Catalog
	global := catalog.c.GlobalAuthorityID
	// The catalog revision is locked before any user row, the same order an
	// admin role set takes, so the two cannot deadlock. Moved refusals are
	// journaled with a finite code, so a same-key retry recovers the same
	// distinct conflict.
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
	next, write, err := p.item.apply(ctx, w, p, state)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	to, err := advancePlatformCatalog(ctx, w, global, p.revision, p.binding.CommandID, next)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := write(ctx, w, to); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: p.expected, AfterVersion: p.expected + 1}, nil
}

func (p *platformPhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	return p.check(ctx, w, command, false)
}

func (p *platformPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	b, feature, _, err := w.FeatureScope(p)
	if err != nil || feature.Operation != p.operation() {
		return RecoveryUnknown, identity.InvalidInputError{Field: "platform_recovery"}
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
