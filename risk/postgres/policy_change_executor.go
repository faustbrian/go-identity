package postgres

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
)

// RiskPolicyChangeExecutorConfig borrows the exact existing service caller,
// native authority, pool and same-Work audit/canonical outbox owners. Construction
// performs no IO; the host retains every dependency's lifetime and shutdown.
type RiskPolicyChangeExecutorConfig struct {
	Pool                   *database.Pool
	Authority              *RiskPolicyChangeAuthority
	Audit                  kernel.AuditContributor
	Lifecycle              kernel.LifecycleContributor
	Coordinator            kernel.CoordinatorConfig
	Caller                 authorization.DecisionContext
	RetentionPolicyVersion uint64
}

// RiskPolicyChangeExecutor composes only the existing Coordinator. Original
// commands/events and native effects own replay; no replacement journal, key
// service, provider callback, background task or private mutation transaction is
// introduced. Concurrent independent calls are safe; each Work remains serial.
type RiskPolicyChangeExecutor struct {
	pool        *database.Pool
	authority   *RiskPolicyChangeAuthority
	coordinator *kernel.Coordinator
	registry    *kernel.ContributorRegistry
	actor       *authority.AuthorityStore
	caller      authorization.DecisionContext
	retention   uint64
	timeout     time.Duration
	policy      kernel.CommandQueryPolicy
}

// NewRiskPolicyChangeExecutor requires exact current service authorization and
// the actual canonical risk-policy capability on the existing outbox. Legacy
// JSON fallback and unbound runtime dependencies fail before admission.
func NewRiskPolicyChangeExecutor(c RiskPolicyChangeExecutorConfig) (*RiskPolicyChangeExecutor, error) {
	if c.Pool == nil || c.Pool.Raw() == nil || c.Authority == nil || c.RetentionPolicyVersion == 0 || c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil {
		return nil, risk.ErrInvalidPolicy
	}
	a, r := c.Authority.config, c.Caller.Request
	if r.Subject.Kind != authorization.SubjectServiceAccount || r.Tenant != authorization.TenantID(a.TenantID) ||
		r.Action != authorization.Action(identity.RiskPolicyChangeOperation().OperationID) || r.Resource.Type != kernel.RiskPolicyResource || r.Resource.ID != authorization.ResourceID(a.RiskPolicyID) ||
		uint64(c.Caller.PolicyRevision) != a.PolicyVersion || c.Coordinator.QueryPolicy.PolicyVersion != a.PolicyVersion || c.Coordinator.AdmissionPolicy.PolicyVersion != a.PolicyVersion ||
		c.Coordinator.MaximumDuration <= 0 || c.Coordinator.MaximumDuration > a.MaximumDuration {
		return nil, risk.ErrInvalidPolicy
	}
	if _, err := identity.ParseSubjectID(string(r.Subject.ID)); err != nil {
		return nil, risk.ErrInvalidPolicy
	}
	canonical, ok := c.Lifecycle.(kernel.CanonicalRiskPolicyLifecycleContributor)
	if !ok || canonical.CanonicalRiskPolicyLifecycleSchema() != identity.LifecycleRiskPolicyChangedV1 {
		return nil, risk.ErrInvalidPolicy
	}
	if _, ok := c.Audit.(kernel.RecoveryContributor); !ok {
		return nil, risk.ErrInvalidPolicy
	}
	if _, ok := c.Lifecycle.(kernel.RecoveryContributor); !ok {
		return nil, risk.ErrInvalidPolicy
	}
	domain, err := kernel.NewRepository(c.Pool, kernel.Config{MaximumDuration: c.Coordinator.MaximumDuration})
	if err != nil {
		return nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, c.Authority, c.Audit, c.Lifecycle})
	if err != nil {
		return nil, err
	}
	coordinator, err := kernel.NewCoordinator(c.Pool, registry, c.Coordinator)
	if err != nil {
		return nil, err
	}
	actor, err := authority.NewAuthorityStore(c.Pool.Raw(), a.MaximumDuration)
	if err != nil {
		return nil, err
	}
	return &RiskPolicyChangeExecutor{pool: c.Pool, authority: c.Authority, coordinator: coordinator, registry: registry, actor: actor, caller: c.Caller.Clone(), retention: c.RetentionPolicyVersion, timeout: c.Coordinator.MaximumDuration, policy: *c.Coordinator.QueryPolicy}, nil
}

func (e *RiskPolicyChangeExecutor) binding(id identity.CommandID) identity.CommandBinding {
	op, a, r := identity.RiskPolicyChangeOperation(), e.authority.config, e.caller.Request
	return identity.CommandBinding{CommandID: id, TenantID: a.TenantID, ActorID: identity.ActorID(r.Subject.ID), ActorKind: r.Subject.Kind, RecordID: string(a.RiskPolicyID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: a.PolicyID, PolicyVersion: a.PolicyVersion, CorrelationID: string(id)}
}

func riskPolicyRecoveryQuery(b identity.CommandBinding) identity.RecoveryQuery {
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, ActorID: b.ActorID, ActorKind: b.ActorKind, RecordID: b.RecordID, OperationID: b.OperationID}
}

func (e *RiskPolicyChangeExecutor) actorScope() authority.AuthorityScope {
	return authority.AuthorityScope{TenantID: authorization.TenantID(e.authority.config.TenantID), PolicyNamespace: e.authority.config.AuthorityNamespace, SubjectID: e.caller.Request.Subject.ID}
}

// Prepare checks current authorization, absence of original command history,
// actual primary predecessor and service epoch before allocating the event.
// Retain the returned command: existing history needs recovery, not renewal.
func (e *RiskPolicyChangeExecutor) Prepare(ctx context.Context, id identity.CommandID, expected uint64) (identity.Command, error) {
	if ctx == nil || e == nil || e.coordinator == nil || expected == 0 || expected == ^uint64(0) {
		return identity.Command{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	b := e.binding(id)
	observed, err := e.coordinator.ObserveCommandAdmission(ctx, riskPolicyRecoveryQuery(b), e.caller)
	if err != nil {
		return identity.Command{}, err
	}
	if !observed.Absent {
		return identity.Command{}, identity.ConflictError{}
	}
	state, err := e.authority.poolState(ctx, e.pool)
	if err != nil {
		return identity.Command{}, err
	}
	current := e.authority.config.Current.Binding()
	if state.revision != expected || state.generation != e.authority.config.Generation || state.version != current.Version() || state.settings != current.Digest() {
		return identity.Command{}, identity.ConflictError{}
	}
	actor, err := e.actor.Get(ctx, e.actorScope())
	if err != nil {
		return identity.Command{}, err
	}
	return e.authority.PrepareChange(b, expected, actor.Version)
}

// Execute retains original intent, current actor epoch, native CAS and required
// effects through one Coordinator. Unknown outcomes never rerun preparation.
// A committed retry returns only historical metadata through current recovery.
func (e *RiskPolicyChangeExecutor) Execute(ctx context.Context, c identity.Command) (identity.CommandResult, error) {
	if ctx == nil || e == nil || e.coordinator == nil {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	s, _, _, _, err := e.authority.decode(c)
	if err != nil || s.Binding != e.binding(s.Binding.CommandID) {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	observed, admissionErr := e.coordinator.ObserveCommandAdmission(ctx, riskPolicyRecoveryQuery(s.Binding), e.caller)
	if admissionErr != nil && (observed.Validate() != nil || observed.Absent || observed.Record.Outcome != identity.CommitOutcomeNotCommitted) {
		return identity.CommandResult{}, admissionErr
	}
	p, err := e.plan(c)
	if err != nil {
		return identity.CommandResult{}, err
	}
	reservation, result, err := e.coordinator.ReserveCommand(ctx, s.Binding, c, p)
	if err != nil || result.Outcome == identity.CommitOutcomeUnknown {
		return result, err
	}
	if result.Outcome == identity.CommitOutcomeCommitted {
		return e.Recover(ctx, s.Binding.CommandID)
	}
	if reservation == (kernel.Reservation{}) {
		return result, admissionErr
	}
	w, err := e.coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer func() { _, _ = e.coordinator.Abort(w, identity.UnavailableError{}) }()
	result, err = e.coordinator.ApplyFeature(ctx, w, c)
	if err != nil {
		return e.coordinator.Abort(w, err)
	}
	return e.coordinator.Commit(w, result)
}

// Recover observes the original durable outcome under current query authority.
// It cannot select a policy, renew evidence, change keys or allocate another ID.
func (e *RiskPolicyChangeExecutor) Recover(ctx context.Context, id identity.CommandID) (identity.CommandResult, error) {
	if ctx == nil || e == nil || e.coordinator == nil {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	return e.coordinator.RecoverFeatureCommand(ctx, riskPolicyRecoveryQuery(e.binding(id)), e.caller)
}

func (e *RiskPolicyChangeExecutor) plan(c identity.Command) (kernel.CommandPlan, error) {
	s, event, _, before, err := e.authority.decode(c)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	b := s.Binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Unix(0, 0).UTC(), Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "risk_policy", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "risk_policy", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(before, 10), "aggregate.after_version": strconv.FormatUint(before+1, 10), "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, s.Operation, "risk_policy", seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	registration := kernel.RiskPolicyChangeRegistration()
	return e.coordinator.PrepareCommandPlan(b, c, kernel.CommandPlan{Contributors: e.registry.Descriptors(), SubjectType: "risk_policy", Feature: &registration,
		Lifecycle: &kernel.LifecyclePlan{EventType: string(identity.LifecycleRiskPolicyChangedV1), BeforeVersion: before, AfterVersion: before + 1, CanonicalEventID: event},
		Audits:    []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: e.retention, RetentionClass: "protected", BindingDigest: digest}}})
}

func (e *RiskPolicyChangeExecutor) authorizeCurrent(ctx context.Context) (err error) {
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	caller := e.caller.Clone()
	now := e.policy.Clock.Now()
	if now.IsZero() {
		return identity.UnavailableError{}
	}
	caller.Request.Environment.Time = now.UTC()
	if caller.Request.Resource.Attributes == nil {
		caller.Request.Resource.Attributes = make(authorization.Attributes)
	}
	for key := range caller.Request.Resource.Attributes {
		if strings.HasPrefix(string(key), "identity.command.") {
			delete(caller.Request.Resource.Attributes, key)
		}
	}
	caller.Request.Resource.Attributes["identity.risk-policy.read"] = authorization.BoolValue(true)
	if len(caller.Request.Resource.Attributes) > 128 {
		return identity.ForbiddenError{}
	}
	decision, err := e.policy.Authorization.Decide(ctx, caller)
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return cause
		}
		return identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(e.authority.config.PolicyVersion) {
		return identity.ForbiddenError{}
	}
	return nil
}

// AssessCurrent selects the actual immutable core policy from the primary row
// under current service authorization/epoch, then performs pure assessment.
// Original scope/signal instants remain untouched. This observation is not a
// protected-effect grant; selected native effects independently lock/recheck
// the same primary policy. No provider, counter or evidence mutation runs here.
func (e *RiskPolicyChangeExecutor) AssessCurrent(ctx context.Context, scope risk.Context, signals []risk.Signal) (risk.Assessment, error) {
	if ctx == nil || e == nil || e.coordinator == nil || scope.Tenant != string(e.authority.config.TenantID) {
		return risk.Assessment{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	current, err := e.CurrentPolicy(ctx)
	if err != nil {
		return risk.Assessment{}, err
	}
	for _, policy := range []risk.Policy{e.authority.config.Current, e.authority.config.Next} {
		if policy.Binding() == current.Binding() {
			return policy.Assess(ctx, scope, signals)
		}
	}
	return risk.Assessment{}, risk.ErrEvidenceUnavailable
}
