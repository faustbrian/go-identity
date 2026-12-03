package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
)

// GlobalAuthorityAdvanceServiceConfig selects one deployment, control-plane
// journal partition, operator and exact versioned cleanup contracts. Policy is
// a separately selected platform policy, not the coordinator's tenant query
// or admission policy. The tenant-shaped journal partition does not grant
// authority or select a tenant for invalidation. Do not mutate caller-owned
// maps during construction; the service snapshots all consumer contracts.
type GlobalAuthorityAdvanceServiceConfig struct {
	ControlPlaneTenantID   identity.TenantID
	GlobalAuthorityID      string
	ActorID                identity.ActorID
	ActorPolicyNamespace   string
	PolicyID               string
	Policy                 CommandQueryPolicy
	RetentionPolicyVersion uint64
	ConsumerContracts      map[string]StatusConsumerContract
}

// GlobalAuthorityAdvanceRequest carries trusted authenticated operator context
// and its observed actor epoch, never an HTTP body or tenant session. Retry
// with the same command identity and semantic intent. An already committed
// response contains pending cleanup, not issuer-key or cleanup completion.
type GlobalAuthorityAdvanceRequest struct {
	CommandID             identity.CommandID
	ExpectedGlobalVersion uint64
	ActorVersion          uint64
	Reason                identity.GlobalAuthorityAdvanceReason
	Caller                authorization.DecisionContext
}

// GlobalAuthorityAdvanceService uses the original PostgreSQL command owner.
// It opens no independent transaction and does not own its primary pool.
type GlobalAuthorityAdvanceService struct {
	owner       *CreationUnitOfWork
	scope       deploymentAuthorityScope
	actorScope  authority.AuthorityScope
	actorStore  *authority.AuthorityStore
	policy      CommandQueryPolicy
	policyID    string
	snapshot    string
	snapshotSHA [32]byte
}

// NewGlobalAuthorityAdvanceService validates the explicitly selected native
// composition without I/O. Apply GlobalAuthorityCascadeMigrationSource and
// initialize the selected operator authority before first use.
func NewGlobalAuthorityAdvanceService(c *Coordinator, r *Repository, config GlobalAuthorityAdvanceServiceConfig) (*GlobalAuthorityAdvanceService, error) {
	owner, err := NewCreationUnitOfWork(c, r, CreationUnitOfWorkConfig{RetentionPolicyVersion: config.RetentionPolicyVersion})
	if err != nil {
		return nil, err
	}
	if r.pool != c.pool || !validCommandQueryPolicy(config.Policy) {
		return nil, coordinatorError()
	}
	scope := deploymentAuthorityScope{partition: config.ControlPlaneTenantID, authorityID: config.GlobalAuthorityID, actor: config.ActorID}
	for _, value := range []string{string(scope.partition), scope.authorityID, string(scope.actor), config.ActorPolicyNamespace, config.PolicyID} {
		if !queryScopeText(value) {
			return nil, coordinatorError()
		}
	}
	actorScope := authority.AuthorityScope{TenantID: authorization.TenantID(scope.partition), PolicyNamespace: config.ActorPolicyNamespace, SubjectID: authorization.SubjectID(scope.actor)}
	if actorScope.Validate() != nil {
		return nil, coordinatorError()
	}
	actorStore, err := authority.NewAuthorityStore(c.pool.Raw(), c.maximumDuration)
	if err != nil {
		return nil, coordinatorError()
	}
	snapshot, err := freezeGlobalAuthorityConsumers(config.ConsumerContracts)
	if err != nil {
		return nil, err
	}
	return &GlobalAuthorityAdvanceService{owner: owner, scope: scope, actorScope: actorScope, actorStore: actorStore,
		policy: config.Policy, policyID: config.PolicyID, snapshot: snapshot, snapshotSHA: sha256.Sum256([]byte(snapshot))}, nil
}

// Format withholds the operator, authority and runtime policy plumbing.
func (*GlobalAuthorityAdvanceService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.GlobalAuthorityAdvanceService(redacted)"))
}

// Format withholds correlated caller context from diagnostic formatting.
func (GlobalAuthorityAdvanceRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.GlobalAuthorityAdvanceRequest(redacted)"))
}

// Advance verifies platform scope before reservation, then locks the deployment
// and current actor epoch inside Work. CAS, cleanup admission, protected audit,
// lifecycle notification and terminal receipt commit or roll back together.
func (s *GlobalAuthorityAdvanceService) Advance(ctx context.Context, req GlobalAuthorityAdvanceRequest) (result identity.CommandResult, err error) {
	if s == nil || s.owner == nil || ctx == nil || req.ActorVersion == 0 {
		return result, identity.InvalidInputError{Field: "global_authority_advance"}
	}
	c := s.owner.coordinator
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	binding := s.binding(req.CommandID)
	spec := identity.GlobalAuthorityAdvanceCommandSpec{Binding: binding, ExpectedVersion: req.ExpectedGlobalVersion,
		Reason: req.Reason, ConsumerManifestSHA256: s.snapshotSHA}
	command, err := identity.NewGlobalAuthorityAdvanceCommand(spec)
	if err != nil {
		return result, err
	}
	q := creationRecoveryQuery(binding)
	if err := s.authorize(bounded, q, req.Caller, req.ActorVersion, true); err != nil {
		return result, err
	}
	reservation, result, err := s.reserve(bounded, command, spec)
	if err != nil {
		return globalAuthorityUnknown(result, err)
	}
	if reservation.state == nil {
		if result.Outcome == identity.CommitOutcomeNotCommitted {
			return s.readReceipt(bounded, q)
		}
		return result, nil
	}
	w, err := c.Begin(bounded, reservation)
	if err != nil {
		// Reservation has been acknowledged. No new caller-selected operation
		// may substitute for this command while the owner resolves its lease.
		return globalAuthorityUnknown(identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeUnknown}, err)
	}
	defer func() {
		if !w.state.closed {
			result, err = c.Abort(w, identity.UnavailableError{})
			result, err = globalAuthorityUnknown(result, err)
		}
	}()
	return globalAuthorityUnknown(s.apply(bounded, w, spec, req.ActorVersion))
}

func (s *GlobalAuthorityAdvanceService) apply(ctx context.Context, w Work, spec identity.GlobalAuthorityAdvanceCommandSpec, actorVersion uint64) (identity.CommandResult, error) {
	c, binding := s.owner.coordinator, spec.Binding
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return c.Abort(w, err)
	}
	aborts := make(map[string]audit.Record, 5)
	for _, class := range []string{"denied", "conflict", "cancelled", "deadline-exceeded", "dependency-failure"} {
		record, err := globalAuthorityAudit(ctx, binding, spec.ExpectedVersion, spec.ExpectedVersion, now, class)
		if err != nil {
			return c.Abort(w, err)
		}
		aborts[class] = record
	}
	w.state.execution.abortAudits = aborts
	// Other kernel writers lock deployment authority before actor authority.
	// Keep this exact order. The provisional CAS is rolled back on stale actor.
	if err := advanceDeploymentAuthorityVersion(ctx, w.Exec, binding.RecordID, spec.ExpectedVersion); err != nil {
		return c.Abort(w, w.fail(ctx, err))
	}
	if err := authority.RequireAuthority(ctx, w, s.actorScope, actorVersion, c.maximumDuration); err != nil {
		return c.Abort(w, w.fail(ctx, globalAuthorityActorError(ctx, err)))
	}
	now, err = w.DatabaseTime(ctx)
	if err != nil {
		return c.Abort(w, err)
	}
	receipt, err := admitGlobalAuthorityCascade(ctx, w, spec, now, s.snapshot)
	if err != nil {
		return c.Abort(w, err)
	}
	w.state.globalAuthorityAdvance = &receipt
	success, err := globalAuthorityAudit(ctx, binding, receipt.BeforeVersion, receipt.AfterVersion, now, "committed")
	if err != nil {
		return c.Abort(w, err)
	}
	if err := w.StageAudit(0, success); err != nil {
		return c.Abort(w, err)
	}
	if err := w.StageLifecycle(0, now); err != nil {
		return c.Abort(w, err)
	}
	return c.Commit(w, identity.CommandResult{
		Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: success.ID(), GlobalAuthorityAdvance: &receipt,
	})
}

// Recover performs current platform authorization and an exact primary
// journal read. It never advances an epoch, reconstructs historical success
// from current state, or declares rollback from an expired lease. Retry an
// unresolved command with its original intent and fresh operator evidence.
func (s *GlobalAuthorityAdvanceService) Recover(ctx context.Context, id identity.CommandID, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if s == nil || s.owner == nil || ctx == nil {
		return identity.CommandResult{}, coordinatorError()
	}
	if _, err := identity.ParseCommandID(string(id)); err != nil {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "command_id"}
	}
	bounded, cancel := context.WithTimeout(ctx, s.owner.coordinator.maximumDuration)
	defer cancel()
	q := creationRecoveryQuery(s.binding(id))
	if err := s.authorize(bounded, q, caller, 0, false); err != nil {
		return identity.CommandResult{}, err
	}
	return s.readReceipt(bounded, q)
}

func (s *GlobalAuthorityAdvanceService) readReceipt(ctx context.Context, q identity.RecoveryQuery) (identity.CommandResult, error) {
	observed, err := s.owner.coordinator.readCommand(ctx, q.CommandID)
	result, err := commandReceipt(q, observed, err)
	if result.Outcome == identity.CommitOutcomeInProgress && !observed.until.After(observed.now) {
		result.Outcome, result.RetryAfter = identity.CommitOutcomeUnknown, 0
	}
	return globalAuthorityUnknown(result, err)
}

func (s *GlobalAuthorityAdvanceService) authorize(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, actorVersion uint64, admission bool) error {
	allowed, err := authorizeGlobalAuthorityOperator(ctx, q, caller, &s.policy, s.scope, admission)
	if err != nil {
		return readFailure(ctx, err)
	}
	if !allowed {
		return identity.ForbiddenError{}
	}
	current, err := s.actorStore.Get(ctx, s.actorScope)
	if err != nil {
		return globalAuthorityActorError(ctx, err)
	}
	if actorVersion != 0 && current.Version != actorVersion {
		return identity.ForbiddenError{}
	}
	return nil
}

func (s *GlobalAuthorityAdvanceService) binding(id identity.CommandID) identity.CommandBinding {
	return identity.CommandBinding{CommandID: id, TenantID: s.scope.partition, ActorID: s.scope.actor,
		ActorKind: authorization.SubjectServiceAccount, OperationID: identity.GlobalAuthorityAdvanceOperation,
		SchemaID: identity.GlobalAuthorityAdvanceSchema, SchemaVersion: 1, PolicyID: s.policyID,
		PolicyVersion: s.policy.PolicyVersion, CorrelationID: string(id), RecordID: s.scope.authorityID}
}

func (s *GlobalAuthorityAdvanceService) reserve(ctx context.Context, command identity.Command, spec identity.GlobalAuthorityAdvanceCommandSpec) (Reservation, identity.CommandResult, error) {
	c, b := s.owner.coordinator, spec.Binding
	key := c.keys.retained[c.keys.current]
	q, err := prepareClaim(command, key)
	if err != nil {
		return Reservation{}, identity.CommandResult{}, err
	}
	// The plan digest includes the audit binding, not audit occurrence time.
	// Native audit records below use primary time from the actual Work.
	seed, err := globalAuthorityAudit(ctx, b, spec.ExpectedVersion, spec.ExpectedVersion, time.Now().UTC().Truncate(time.Microsecond), "conflict")
	if err != nil {
		return Reservation{}, identity.CommandResult{}, err
	}
	digest, err := AuditBindingDigest(b, seed)
	if err != nil {
		return Reservation{}, identity.CommandResult{}, err
	}
	lifecycle := globalAuthorityLifecyclePlan(spec)
	plan := CommandPlan{Contributors: s.owner.contributors, Lifecycle: &lifecycle,
		Audits: []AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: digest,
			RetentionPolicyVersion: s.owner.retention, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}}
	return c.reservePreparedCommand(ctx, b, command, q, plan, nil, nil)
}

func globalAuthorityAudit(ctx context.Context, b identity.CommandBinding, before, after uint64, now time.Time, class string) (audit.Record, error) {
	return securityMutationAudit(ctx, b, before, after, now, class, b.OperationID, deploymentAuthoritySubject, b.RecordID, "protected", false)
}

func globalAuthorityActorError(ctx context.Context, err error) error {
	if errors.Is(err, authority.ErrAuthorityDenied) {
		return identity.ForbiddenError{}
	}
	return readFailure(ctx, err)
}

func globalAuthorityUnknown(result identity.CommandResult, err error) (identity.CommandResult, error) {
	if result.Outcome == identity.CommitOutcomeUnknown {
		return result, identity.UnknownCommitError{CommandID: result.Binding.CommandID}
	}
	return result, err
}
