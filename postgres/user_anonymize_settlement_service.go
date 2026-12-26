package postgres

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeSettlementServiceConfig borrows the pool and the same-Work audit
// and lifecycle owners. Caller is the deployment reconciler's service-account
// decision context for the settlement action: it fixes only the subject, the
// action and the policy revision, and must leave the tenant and the resource
// ID empty. Each call decides for its own scope's tenant and identity.user.
// Construction performs no IO; the host owns every dependency's lifetime.
type UserAnonymizeSettlementServiceConfig struct {
	Pool                   *database.Pool
	Audit                  AuditContributor
	Lifecycle              LifecycleContributor
	Coordinator            CoordinatorConfig
	Caller                 authorization.DecisionContext
	PolicyID               string
	PolicyVersion          uint64
	RetentionPolicyVersion uint64
	// Absence, when set, closes frozen consumers this graph never composed
	// as never-composed. Without it every consumer needs an application.
	Absence UserAnonymizeConsumerAbsence
}

// UserAnonymizeSettlementService terminalizes admitted anonymization cascades
// through the one Coordinator: a distinct owner transaction per settlement,
// with its command journal, protected audit and identity.anonymized.v1. It
// owns no worker or private transaction protocol. Concurrent calls are safe.
type UserAnonymizeSettlementService struct {
	pool        *database.Pool
	coordinator *Coordinator
	registry    *ContributorRegistry
	owner       UserAnonymizeSettlement
	caller      authorization.DecisionContext
	policyID    string
	policy      uint64
	retention   uint64
	timeout     time.Duration
}

// NewUserAnonymizeSettlementService requires a service-account caller for the
// settlement action and recoverable audit and lifecycle owners.
func NewUserAnonymizeSettlementService(c UserAnonymizeSettlementServiceConfig) (*UserAnonymizeSettlementService, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_settlement_service"}
	r := c.Caller.Request
	if c.Pool == nil || c.Pool.Raw() == nil || c.RetentionPolicyVersion == 0 || c.PolicyVersion == 0 || !queryScopeText(c.PolicyID) ||
		c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil || c.Coordinator.MaximumDuration <= 0 ||
		r.Subject.Kind != authorization.SubjectServiceAccount || r.Action != authorization.Action(identity.UserAnonymizeSettleOperation().OperationID) ||
		uint64(c.Caller.PolicyRevision) != c.PolicyVersion || c.Coordinator.QueryPolicy.PolicyVersion != c.PolicyVersion || c.Coordinator.AdmissionPolicy.PolicyVersion != c.PolicyVersion ||
		r.Tenant != "" || r.Resource.ID != "" || r.Resource.Type != "" && r.Resource.Type != "identity.user" {
		return nil, invalid
	}
	if _, err := identity.ParseSubjectID(string(r.Subject.ID)); err != nil {
		return nil, invalid
	}
	if _, ok := c.Audit.(RecoveryContributor); !ok {
		return nil, invalid
	}
	if _, ok := c.Lifecycle.(RecoveryContributor); !ok {
		return nil, invalid
	}
	domain, err := NewRepository(c.Pool, Config{MaximumDuration: c.Coordinator.MaximumDuration})
	if err != nil {
		return nil, err
	}
	owner := UserAnonymizeSettlement{absence: c.Absence}
	registry, err := NewContributorRegistry([]Contributor{domain, owner, c.Audit, c.Lifecycle})
	if err != nil {
		return nil, err
	}
	coordinator, err := NewCoordinator(c.Pool, registry, c.Coordinator)
	if err != nil {
		return nil, err
	}
	return &UserAnonymizeSettlementService{pool: c.Pool, coordinator: coordinator, registry: registry, owner: owner, caller: c.Caller.Clone(),
		policyID: c.PolicyID, policy: c.PolicyVersion, retention: c.RetentionPolicyVersion, timeout: c.Coordinator.MaximumDuration}, nil
}

func (s *UserAnonymizeSettlementService) binding(id identity.CommandID, scope UserAnonymizeCascadeScope) identity.CommandBinding {
	op := identity.UserAnonymizeSettleOperation()
	return identity.CommandBinding{CommandID: id, TenantID: scope.TenantID, ActorID: identity.ActorID(s.caller.Request.Subject.ID), ActorKind: s.caller.Request.Subject.Kind,
		RecordID: string(scope.UserID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.policyID, PolicyVersion: s.policy,
		CorrelationID: string(id)}
}

// callerFor is the per-scope decision context: the configured subject, action
// and revision for exactly this cascade's tenant and user. The policy decides
// each scope on its own.
func (s *UserAnonymizeSettlementService) callerFor(scope UserAnonymizeCascadeScope) authorization.DecisionContext {
	dc := s.caller.Clone()
	dc.Request.Tenant = authorization.TenantID(scope.TenantID)
	dc.Request.Resource.Type = "identity.user"
	dc.Request.Resource.ID = authorization.ResourceID(scope.UserID)
	return dc
}

func userAnonymizeSettleRecoveryQuery(b identity.CommandBinding) identity.RecoveryQuery {
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, ActorID: b.ActorID, ActorKind: b.ActorKind, RecordID: b.RecordID, OperationID: b.OperationID}
}

// Observe reports what still blocks settlement of the pending generation and
// the user version a settlement must name. It reads only; it is not a grant.
// A database without the whole owner-application chain is ForbiddenError.
func (s *UserAnonymizeSettlementService) Observe(ctx context.Context, scope UserAnonymizeCascadeScope) (UserAnonymizeOpenClosure, uint64, error) {
	if ctx == nil || s == nil || s.coordinator == nil {
		return UserAnonymizeOpenClosure{}, 0, identity.InvalidInputError{Field: "user_anonymize_settlement"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	if err := RequireUserAnonymizeConsumerOwners(ctx, s.pool); err != nil {
		return UserAnonymizeOpenClosure{}, 0, err
	}
	return s.observe(ctx, scope)
}

// observe reads the open closure and user version in one read-only snapshot.
func (s *UserAnonymizeSettlementService) observe(ctx context.Context, scope UserAnonymizeCascadeScope) (UserAnonymizeOpenClosure, uint64, error) {
	tx, err := s.pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return UserAnonymizeOpenClosure{}, 0, readFailure(ctx, err)
	}
	defer func() {
		//glippy:ignore context/no-background -- release the observation read transaction even after caller cancellation.
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	var version string
	var held bool
	err = tx.QueryRow(ctx, `SELECT u.version::text,u.legal_hold FROM identity.users u JOIN identity.user_anonymize_cascades c ON (c.tenant_id,c.user_id)=(u.tenant_id,u.user_id)
 WHERE c.tenant_id=$1 AND c.cascade_id=$2 AND c.generation=$3::text::numeric AND c.user_id=$4 AND c.state='pending'`,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID)).Scan(&version, &held)
	if errors.Is(err, pgx.ErrNoRows) {
		return UserAnonymizeOpenClosure{}, 0, identity.ConflictError{}
	}
	if err != nil {
		return UserAnonymizeOpenClosure{}, 0, readFailure(ctx, err)
	}
	read := func(ctx context.Context, sql string, args []any, dest ...any) error {
		return tx.QueryRow(ctx, sql, args...).Scan(dest...)
	}
	open, err := openUserAnonymizeClosure(ctx, read, scope, held)
	if err != nil {
		return UserAnonymizeOpenClosure{}, 0, err
	}
	// A consumer this graph never composed does not block settlement; the
	// settlement records it under the composition record's lock.
	proven, err := neverComposed(ctx, s.owner.absence, read, scope, open.ConsumerIDs, false)
	if err != nil {
		return UserAnonymizeOpenClosure{}, 0, err
	}
	if len(proven) != 0 {
		remaining := open.ConsumerIDs[:0:0]
		for _, id := range open.ConsumerIDs {
			if !slices.Contains(proven, id) {
				remaining = append(remaining, id)
			}
		}
		open.Consumers -= len(proven)
		open.ConsumerIDs = remaining
	}
	v, err := strconv.ParseUint(version, 10, 64)
	if err != nil {
		return UserAnonymizeOpenClosure{}, 0, identity.UnavailableError{}
	}
	return open, v, nil
}

// Settle terminalizes one pending generation at the observed user version. An
// incomplete closure is ErrUserAnonymizeSettlementPending and writes nothing; a
// committed original command is recovered, never rerun. A database without
// the whole owner-application chain is ForbiddenError, never pending.
func (s *UserAnonymizeSettlementService) Settle(ctx context.Context, id identity.CommandID, scope UserAnonymizeSettlementScope) (identity.CommandResult, error) {
	if ctx == nil || s == nil || s.coordinator == nil {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "user_anonymize_settlement"}
	}
	b := s.binding(id, scope.Cascade)
	c, err := s.owner.PrepareSettle(b, scope)
	if err != nil {
		return identity.CommandResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	// Without the whole owner-application chain no cascade can ever settle;
	// that is a hard ForbiddenError, never a pending result.
	if err := RequireUserAnonymizeConsumerOwners(ctx, s.pool); err != nil {
		return identity.CommandResult{}, err
	}
	observed, admissionErr := s.coordinator.ObserveCommandAdmission(ctx, userAnonymizeSettleRecoveryQuery(b), s.callerFor(scope.Cascade))
	if admissionErr != nil && (observed.Validate() != nil || observed.Absent || observed.Record.Outcome != identity.CommitOutcomeNotCommitted) {
		return identity.CommandResult{}, admissionErr
	}
	if observed.Absent {
		// A fresh settlement first observes the closure outside any journal:
		// an incomplete one answers ErrUserAnonymizeSettlementPending and
		// reserves nothing. The contributor repeats the check under the
		// user and cascade locks; a closure that reopened in between is a
		// ConflictError there.
		open, _, err := s.observe(ctx, scope.Cascade)
		if err != nil {
			return identity.CommandResult{}, err
		}
		if open.Consumers != 0 || open.Objects != 0 {
			return identity.CommandResult{}, ErrUserAnonymizeSettlementPending
		}
	}
	//glippy:ignore callee-drops-context -- This closed kernel mutation selects only the synchronous in-memory codec; reservation retains the bounded caller context.
	p, err := s.plan(b, c, scope)
	if err != nil {
		return identity.CommandResult{}, err
	}
	reservation, result, err := s.coordinator.ReserveCommand(ctx, b, c, p)
	if err != nil || result.Outcome == identity.CommitOutcomeUnknown {
		return result, err
	}
	if result.Outcome == identity.CommitOutcomeCommitted {
		return s.Recover(ctx, id, scope.Cascade)
	}
	if reservation == (Reservation{}) {
		return result, admissionErr
	}
	w, err := s.coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
	defer func() { _, _ = s.coordinator.Abort(w, identity.UnavailableError{}) }()
	result, err = s.coordinator.ApplyFeature(ctx, w, c)
	if err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		aborted, abortErr := s.coordinator.Abort(w, err)
		return aborted, abortErr
	}
	//glippy:ignore callee-drops-context -- Commit uses the original execution deadline; only failure rollback uses Abort's bounded detached cleanup.
	return s.coordinator.Commit(w, result)
}

// Recover observes the original settlement outcome under current query
// authority. It cannot renew or rerun a settlement.
func (s *UserAnonymizeSettlementService) Recover(ctx context.Context, id identity.CommandID, scope UserAnonymizeCascadeScope) (identity.CommandResult, error) {
	if ctx == nil || s == nil || s.coordinator == nil {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "user_anonymize_settlement"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.coordinator.RecoverFeatureCommand(ctx, userAnonymizeSettleRecoveryQuery(s.binding(id, scope)), s.callerFor(scope))
}

func (s *UserAnonymizeSettlementService) plan(b identity.CommandBinding, c identity.Command, scope UserAnonymizeSettlementScope) (CommandPlan, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return CommandPlan{}, err
	}
	before, after := strconv.FormatUint(scope.UserVersion, 10), strconv.FormatUint(scope.UserVersion+1, 10)
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Unix(0, 0).UTC(), Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: userAnonymizeSettleSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": userAnonymizeSettleSubject,
			"aggregate.id": b.RecordID, "aggregate.before_version": before, "aggregate.after_version": after, "retention.class": "protected"}})
	if err != nil {
		return CommandPlan{}, err
	}
	op := identity.UserAnonymizeSettleOperation()
	digest, err := FeatureAuditBindingDigest(b, op, userAnonymizeSettleSubject, seed)
	if err != nil {
		return CommandPlan{}, err
	}
	registration := UserAnonymizeSettleRegistration()
	return s.coordinator.PrepareCommandPlan(b, c, CommandPlan{Contributors: s.registry.Descriptors(), SubjectType: userAnonymizeSettleSubject, Feature: &registration,
		Lifecycle: &LifecyclePlan{EventType: identity.UserAnonymizedEvent, BeforeVersion: scope.UserVersion, AfterVersion: scope.UserVersion + 1},
		Audits: []AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384,
			RetentionPolicyVersion: s.retention, RetentionClass: "protected", BindingDigest: digest}}})
}
