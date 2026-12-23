package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// TenantResource is the exact current-authorization resource for one
// directory tenant. A user, anonymous flow or deployment resource cannot
// substitute for it.
const TenantResource = "identity.tenant"

const (
	tenantLifecycleSubject    = "tenant"
	tenantDisabledEvent       = identity.TenantDisabledEvent
	tenantRestoredEvent       = identity.TenantRestoredEvent
	tenantVersionField        = "tenant.version"
	tenantActorEpochField     = "tenant.actor-epoch"
	tenantLifecycleContractID = "identity.directory.tenant-lifecycle"
)

var tenantLifecycleContributor = ContributorDescriptor{Owner: "identity/postgres", ContractID: tenantLifecycleContractID, Version: 1}

// TenantDisableRegistration identifies the native kernel owner of a tenant
// disable. Registration grants no operator authority or permission to mutate.
func TenantDisableRegistration() FeatureRegistration {
	return FeatureRegistration{Operation: identity.TenantDisableOperation(), Contributor: tenantLifecycleContributor}
}

// TenantRestoreRegistration identifies the native kernel owner of a tenant
// restore. Registration grants no operator authority or permission to mutate.
func TenantRestoreRegistration() FeatureRegistration {
	return FeatureRegistration{Operation: identity.TenantRestoreOperation(), Contributor: tenantLifecycleContributor}
}

func tenantLifecycleRecordEvent(reg FeatureRegistration) string {
	switch reg {
	case TenantDisableRegistration():
		return tenantDisabledEvent
	case TenantRestoreRegistration():
		return tenantRestoredEvent
	default:
		return ""
	}
}

func tenantLifecycleOperation(id string) bool {
	return id == identity.TenantDisableOperation().OperationID || id == identity.TenantRestoreOperation().OperationID
}

// TenantLifecycleExecutorConfig selects the trusted operator service account
// and the existing native command, audit and outbox owners. ActorTenantID is
// the control-plane tenant: authorization decisions are evaluated there, with
// the target as resource {identity.tenant, target}, and AuthorityNamespace
// locates the operator's go-authorization epoch in it. Neither comes from the
// request. All dependencies stay borrowed; construction performs no I/O.
type TenantLifecycleExecutorConfig struct {
	Pool                   *database.Pool
	Audit                  AuditContributor
	Lifecycle              LifecycleContributor
	Coordinator            CoordinatorConfig
	ActorID                identity.ActorID
	ActorTenantID          identity.TenantID
	AuthorityNamespace     string
	PolicyID               string
	RetentionPolicyVersion uint64
}

// TenantLifecycleRequest carries one operator-authenticated intent. Retry with
// the same CommandID and intent; a changed intent under the same ID conflicts.
// ExpectedTenantVersion is the version the operator observed, so a disable or
// restore prepared against an older version fails instead of acting twice.
type TenantLifecycleRequest struct {
	CommandID             identity.CommandID
	TenantID              identity.TenantID
	ExpectedTenantVersion uint64
	ActorVersion          uint64
	Caller                authorization.DecisionContext
}

// Format withholds correlated caller context.
func (TenantLifecycleRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.TenantLifecycleRequest(redacted)")
}

// TenantLifecycleExecutor disables and restores a tenant's directory authority
// through the original Coordinator. Each committed transition advances the
// tenant version by one, flips enabled, records one immutable journal row, one
// protected audit record and one tenant.disabled.v1 or tenant.restored.v1
// lifecycle event in the same transaction. Readers that check
// RequireActiveDirectoryAuthority or GetDirectoryAuthority observe the change at
// commit, and any work admitted against the old version is refused.
type TenantLifecycleExecutor struct {
	pool        *database.Pool
	owner       *tenantLifecycleAuthority
	coordinator *Coordinator
	registry    *ContributorRegistry
	actor       *authority.AuthorityStore
	actorScope  authority.AuthorityScope
	policyID    string
	policy      uint64
	retention   uint64
	timeout     time.Duration
}

// NewTenantLifecycleExecutor validates composition without I/O. Install
// TenantLifecycleMigrationSource and initialize the operator's authority epoch
// first. The audit and lifecycle contributors must support recovery.
func NewTenantLifecycleExecutor(c TenantLifecycleExecutorConfig) (*TenantLifecycleExecutor, error) {
	invalid := identity.InvalidInputError{Field: "tenant_lifecycle_executor"}
	if c.Pool == nil || c.Pool.Raw() == nil || c.Audit == nil || c.Lifecycle == nil || c.RetentionPolicyVersion == 0 ||
		c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil ||
		c.Coordinator.QueryPolicy.PolicyVersion != c.Coordinator.AdmissionPolicy.PolicyVersion || c.Coordinator.MaximumDuration <= 0 {
		return nil, invalid
	}
	for _, value := range []string{string(c.ActorID), string(c.ActorTenantID), c.AuthorityNamespace, c.PolicyID} {
		if !queryScopeText(value) {
			return nil, invalid
		}
	}
	scope := authority.AuthorityScope{TenantID: authorization.TenantID(c.ActorTenantID), PolicyNamespace: c.AuthorityNamespace, SubjectID: authorization.SubjectID(c.ActorID)}
	if scope.Validate() != nil {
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
	// Decide in the control plane, not the target tenant: a tenant's own
	// policy must not be able to deny or block its platform disablement.
	query, admission := *c.Coordinator.QueryPolicy, *c.Coordinator.AdmissionPolicy
	query.tenantLifecycleDecisionTenant, admission.tenantLifecycleDecisionTenant = c.ActorTenantID, c.ActorTenantID
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &admission
	owner := &tenantLifecycleAuthority{actor: c.ActorID, scope: scope, policyID: c.PolicyID, policy: c.Coordinator.AdmissionPolicy.PolicyVersion, timeout: c.Coordinator.MaximumDuration}
	registry, err := NewContributorRegistry([]Contributor{domain, owner, c.Audit, c.Lifecycle})
	if err != nil {
		return nil, err
	}
	coordinator, err := NewCoordinator(c.Pool, registry, c.Coordinator)
	if err != nil {
		return nil, err
	}
	actor, err := authority.NewAuthorityStore(c.Pool.Raw(), c.Coordinator.MaximumDuration)
	if err != nil {
		return nil, err
	}
	return &TenantLifecycleExecutor{pool: c.Pool, owner: owner, coordinator: coordinator, registry: registry, actor: actor, actorScope: scope,
		policyID: c.PolicyID, policy: owner.policy, retention: c.RetentionPolicyVersion, timeout: c.Coordinator.MaximumDuration}, nil
}

// Format withholds operator and runtime plumbing.
func (*TenantLifecycleExecutor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.TenantLifecycleExecutor(redacted)")
}

// Disable flips an enabled tenant to disabled and advances its version.
func (e *TenantLifecycleExecutor) Disable(ctx context.Context, req TenantLifecycleRequest) (identity.CommandResult, error) {
	return e.execute(ctx, TenantDisableRegistration(), req)
}

// Restore flips a disabled tenant back to enabled and advances its version
// again; it never revives the version a tenant had before it was disabled.
func (e *TenantLifecycleExecutor) Restore(ctx context.Context, req TenantLifecycleRequest) (identity.CommandResult, error) {
	return e.execute(ctx, TenantRestoreRegistration(), req)
}

// Recover returns the original durable outcome of one command under current
// query authorization. It performs no mutation and never infers success from
// current tenant state.
func (e *TenantLifecycleExecutor) Recover(ctx context.Context, operation identity.FeatureOperation, tenant identity.TenantID, id identity.CommandID, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if ctx == nil || e == nil || e.coordinator == nil || !tenantLifecycleOperation(operation.OperationID) || !queryScopeText(string(tenant)) {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "tenant_lifecycle"}
	}
	bounded, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	return e.coordinator.RecoverFeatureCommand(bounded, tenantLifecycleQuery(e.owner.binding(operation, tenant, id)), caller)
}

func (e *TenantLifecycleExecutor) execute(ctx context.Context, reg FeatureRegistration, req TenantLifecycleRequest) (identity.CommandResult, error) {
	if ctx == nil || e == nil || e.coordinator == nil || req.ExpectedTenantVersion == 0 || req.ExpectedTenantVersion == ^uint64(0) ||
		req.ActorVersion == 0 || !queryScopeText(string(req.TenantID)) {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "tenant_lifecycle"}
	}
	if _, err := identity.ParseCommandID(string(req.CommandID)); err != nil {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "command_id"}
	}
	bounded, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	b := e.owner.binding(reg.Operation, req.TenantID, req.CommandID)
	q := tenantLifecycleQuery(b)
	observed, admissionErr := e.coordinator.ObserveCommandAdmission(bounded, q, req.Caller)
	if admissionErr != nil && (observed.Validate() != nil || observed.Absent || observed.Record.Outcome != identity.CommitOutcomeNotCommitted) {
		return identity.CommandResult{}, admissionErr
	}
	if observed.Absent {
		// The operator's current epoch must match what the caller authenticated
		// with; Apply rechecks it under lock.
		current, err := e.actor.Get(bounded, e.actorScope)
		if err != nil {
			return identity.CommandResult{}, tenantActorError(bounded, err)
		}
		if current.Version != req.ActorVersion {
			return identity.CommandResult{}, identity.ForbiddenError{}
		}
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: reg.Operation, Binding: b, Fields: []identity.FeatureField{
		{Name: tenantVersionField, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: req.ExpectedTenantVersion}},
		{Name: tenantActorEpochField, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: req.ActorVersion}},
	}})
	if err != nil {
		return identity.CommandResult{}, err
	}
	//glippy:ignore callee-drops-context -- the root context only scopes prepareClaim's synchronous in-memory OAuth callback codecs, which this tenant operation never selects; the bounded ctx is used for every I/O below.
	plan, err := e.plan(reg, b, req.ExpectedTenantVersion, command)
	if err != nil {
		return identity.CommandResult{}, err
	}
	reservation, result, err := e.coordinator.ReserveCommand(bounded, b, command, plan)
	if err != nil || result.Outcome == identity.CommitOutcomeUnknown {
		return tenantLifecycleUnknown(result, err)
	}
	if result.Outcome == identity.CommitOutcomeCommitted {
		return e.coordinator.RecoverFeatureCommand(bounded, q, req.Caller)
	}
	if reservation == (Reservation{}) {
		return result, admissionErr
	}
	w, err := e.coordinator.Begin(bounded, reservation)
	if err != nil {
		return tenantLifecycleUnknown(identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown}, err)
	}
	defer func() {
		// Inert after Commit or explicit Abort; never replaces the returned result.
		//glippy:ignore callee-drops-context -- Coordinator terminalization deliberately detaches with its own bounded cleanup budget so an expired request cannot strand Work.
		_, _ = e.coordinator.Abort(w, identity.UnavailableError{})
	}()
	applied, err := e.coordinator.ApplyFeature(bounded, w, command)
	if err != nil {
		//glippy:ignore callee-drops-context -- Coordinator terminalization deliberately detaches with its own bounded cleanup budget so an expired request cannot strand Work.
		return tenantLifecycleUnknown(e.coordinator.Abort(w, err))
	}
	//glippy:ignore callee-drops-context -- Coordinator terminalization deliberately detaches with its own bounded cleanup budget so an expired request cannot strand Work.
	return tenantLifecycleUnknown(e.coordinator.Commit(w, applied))
}

func (e *TenantLifecycleExecutor) plan(reg FeatureRegistration, b identity.CommandBinding, before uint64, command identity.Command) (CommandPlan, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return CommandPlan{}, err
	}
	// The seed claims no occurrence time; Work supplies primary time and ID.
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Unix(0, 0).UTC(), Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: tenantLifecycleSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": tenantLifecycleSubject, "aggregate.id": b.RecordID,
			"aggregate.before_version": strconv.FormatUint(before, 10), "aggregate.after_version": strconv.FormatUint(before+1, 10), "retention.class": "protected"}})
	if err != nil {
		return CommandPlan{}, err
	}
	digest, err := FeatureAuditBindingDigest(b, reg.Operation, tenantLifecycleSubject, seed)
	if err != nil {
		return CommandPlan{}, err
	}
	return e.coordinator.PrepareCommandPlan(b, command, CommandPlan{Contributors: e.registry.Descriptors(), SubjectType: tenantLifecycleSubject, Feature: &reg,
		Lifecycle: &LifecyclePlan{EventType: tenantLifecycleRecordEvent(reg), BeforeVersion: before, AfterVersion: before + 1},
		Audits: []AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384,
			RetentionPolicyVersion: e.retention, RetentionClass: "protected", BindingDigest: digest}}})
}

func tenantLifecycleQuery(b identity.CommandBinding) identity.RecoveryQuery {
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, ActorID: b.ActorID, ActorKind: b.ActorKind, RecordID: b.RecordID, OperationID: b.OperationID}
}

func tenantLifecycleUnknown(result identity.CommandResult, err error) (identity.CommandResult, error) {
	if result.Outcome == identity.CommitOutcomeUnknown {
		return result, identity.UnknownCommitError{CommandID: result.Binding.CommandID}
	}
	return result, err
}

func tenantActorError(ctx context.Context, err error) error {
	if errors.Is(err, authority.ErrAuthorityDenied) {
		return identity.ForbiddenError{}
	}
	return readFailure(ctx, err)
}

// tenantLifecycleAuthority is the kernel's own feature contributor for tenant
// disable and restore. It borrows serial Work and opens no transaction.
type tenantLifecycleAuthority struct {
	actor    identity.ActorID
	scope    authority.AuthorityScope
	policyID string
	policy   uint64
	timeout  time.Duration
}

func (*tenantLifecycleAuthority) Descriptor() ContributorDescriptor {
	return tenantLifecycleContributor
}

func (*tenantLifecycleAuthority) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{identity.TenantDisableOperation(), identity.TenantRestoreOperation()}
}

func (a *tenantLifecycleAuthority) binding(op identity.FeatureOperation, tenant identity.TenantID, id identity.CommandID) identity.CommandBinding {
	return identity.CommandBinding{CommandID: id, TenantID: tenant, RecordID: string(tenant), ActorID: a.actor, ActorKind: authorization.SubjectServiceAccount,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: a.policyID, PolicyVersion: a.policy, CorrelationID: string(id)}
}

func (a *tenantLifecycleAuthority) decode(c identity.Command) (identity.FeatureCommandSpec, FeatureRegistration, uint64, uint64, error) {
	invalid := identity.InvalidInputError{Field: "tenant_lifecycle_command"}
	s, ok := c.Feature()
	if a == nil || !ok || len(s.Fields) != 2 {
		return s, FeatureRegistration{}, 0, 0, invalid
	}
	var reg FeatureRegistration
	switch s.Operation {
	case identity.TenantDisableOperation():
		reg = TenantDisableRegistration()
	case identity.TenantRestoreOperation():
		reg = TenantRestoreRegistration()
	default:
		return s, FeatureRegistration{}, 0, 0, invalid
	}
	if s.Binding != a.binding(s.Operation, s.Binding.TenantID, s.Binding.CommandID) || !queryScopeText(string(s.Binding.TenantID)) {
		return s, FeatureRegistration{}, 0, 0, invalid
	}
	var before, epoch uint64
	for _, f := range s.Fields {
		if f.Value.Kind != identity.FeatureUint64 || f.Value.Uint64 == 0 || f.Value.Uint64 == ^uint64(0) {
			return s, FeatureRegistration{}, 0, 0, invalid
		}
		switch f.Name {
		case tenantVersionField:
			before = f.Value.Uint64
		case tenantActorEpochField:
			epoch = f.Value.Uint64
		default:
			return s, FeatureRegistration{}, 0, 0, invalid
		}
	}
	if before == 0 || epoch == 0 {
		return s, FeatureRegistration{}, 0, 0, invalid
	}
	return s, reg, before, epoch, nil
}

// ValidateFeatureCommand binds the exact intent, successor and the required
// protected audit and scalar lifecycle declaration before any claim.
func (a *tenantLifecycleAuthority) ValidateFeatureCommand(c identity.Command, p CommandPlan) error {
	s, reg, before, _, err := a.decode(c)
	if err != nil || p.Feature == nil || *p.Feature != reg || p.SubjectType != tenantLifecycleSubject || p.Lifecycle == nil ||
		p.Lifecycle.EventType != tenantLifecycleRecordEvent(reg) || p.Lifecycle.EventIndex != 0 || p.Lifecycle.CanonicalEventID != "" ||
		p.Lifecycle.BeforeVersion != before || p.Lifecycle.AfterVersion != before+1 || len(p.Audits) != 1 ||
		p.Capability != nil || p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation {
		return identity.InvalidInputError{Field: "tenant_lifecycle_plan"}
	}
	plan := p.Audits[0]
	if plan.EventType != s.Operation.OperationID || plan.SchemaVersion != 1 || !plan.Required || plan.RequiredRecordCount != 1 ||
		plan.RetentionClass != "protected" || plan.RetentionPolicyVersion == 0 {
		return identity.InvalidInputError{Field: "tenant_lifecycle_plan"}
	}
	return nil
}

func (a *tenantLifecycleAuthority) requireActor(ctx context.Context, w Work, epoch uint64) error {
	err := authority.RequireAuthority(ctx, w, a.scope, epoch, a.timeout)
	if errors.Is(err, authority.ErrAuthorityDenied) {
		return identity.ForbiddenError{}
	}
	return err
}

// ApplyFeature CASes the exact tenant version and enabled state, then retains
// the immutable transition in the same Work. Lock order matches the global
// authority writer: tenant authority first, then the operator epoch.
func (a *tenantLifecycleAuthority) ApplyFeature(ctx context.Context, w Work, c identity.Command) (identity.FeatureReceipt, error) {
	s, reg, before, epoch, err := a.decode(c)
	if ctx == nil || err != nil || w.RequireFeatureCommand(ctx, a, c) != nil {
		return identity.FeatureReceipt{}, identity.InvalidInputError{Field: "tenant_lifecycle_command"}
	}
	b, scope, life, err := w.FeatureScope(a)
	if err != nil || b != s.Binding || scope != reg || life.BeforeVersion != before || life.AfterVersion != before+1 {
		return identity.FeatureReceipt{}, identity.InvalidInputError{Field: "tenant_lifecycle_command"}
	}
	restore := reg == TenantRestoreRegistration()
	n, err := w.Exec(ctx, `UPDATE identity.tenant_authorities SET version=version+1,enabled=$3
 WHERE tenant_id=$1 AND version=$2::text::numeric AND enabled=NOT $3`, string(b.TenantID), strconv.FormatUint(before, 10), restore)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	if err := a.requireActor(ctx, w, epoch); err != nil {
		return identity.FeatureReceipt{}, err
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	if _, err := w.Exec(ctx, `INSERT INTO identity.tenant_lifecycle_transitions(command_id,tenant_id,operation,before_version,after_version,enabled_after,actor_id,actor_epoch)
 VALUES($1,$2,$3,$4::text::numeric,$5::text::numeric,$6,$7,$8::text::numeric)`, command, string(b.TenantID), b.OperationID,
		strconv.FormatUint(before, 10), strconv.FormatUint(before+1, 10), restore, string(b.ActorID), strconv.FormatUint(epoch, 10)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: before, AfterVersion: before + 1}, nil
}

// CheckFeatureCommit rechecks the operator epoch and the exact retained
// transition after every provisional participant, just before commit.
func (a *tenantLifecycleAuthority) CheckFeatureCommit(ctx context.Context, w Work, c identity.Command) error {
	s, reg, before, epoch, err := a.decode(c)
	if err != nil {
		return err
	}
	b, scope, _, err := w.FeatureScope(a)
	if err != nil || b != s.Binding || scope != reg {
		return identity.InvalidInputError{Field: "tenant_lifecycle_command"}
	}
	if err := a.requireActor(ctx, w, epoch); err != nil {
		return err
	}
	status, err := tenantLifecycleEffect(ctx, w, b, LifecyclePlan{BeforeVersion: before, AfterVersion: before + 1})
	if err != nil {
		return err
	}
	if status != RecoveryCommitted {
		return identity.ConflictError{}
	}
	return nil
}

type tenantLifecycleQueryWork interface {
	Query(context.Context, string, ...any) (*WorkRows, error)
}

// tenantLifecycleEffect locks the current tenant row first, then reads its
// immutable history in a separate statement, so a lock wait cannot pair a new
// tenant version with a stale history snapshot.
func tenantLifecycleEffect(ctx context.Context, w tenantLifecycleQueryWork, b identity.CommandBinding, life LifecyclePlan) (RecoveryStatus, error) {
	rows, err := w.Query(ctx, `SELECT version::text FROM identity.tenant_authorities WHERE tenant_id=$1 FOR SHARE`, string(b.TenantID))
	if err != nil {
		return RecoveryUnknown, err
	}
	var current string
	matched := rows.Next() && rows.Scan(&current) == nil
	if rows.Next() || rows.Err() != nil {
		matched = false
	}
	rows.Close()
	version, err := strconv.ParseUint(current, 10, 64)
	if !matched || err != nil || version == 0 {
		return RecoveryUnknown, identity.UnavailableError{}
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	rows, err = w.Query(ctx, `SELECT tenant_id,operation,before_version::text,after_version::text,actor_id FROM identity.tenant_lifecycle_transitions WHERE command_id=$1`, command)
	if err != nil {
		return RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return RecoveryUnknown, rows.Err()
		}
		return RecoveryNotCommitted, nil
	}
	var tenant, operation, before, after, actor string
	matched = rows.Scan(&tenant, &operation, &before, &after, &actor) == nil
	if rows.Next() || rows.Err() != nil {
		matched = false
	}
	if matched && tenant == string(b.TenantID) && operation == b.OperationID && before == strconv.FormatUint(life.BeforeVersion, 10) &&
		after == strconv.FormatUint(life.AfterVersion, 10) && bytes.Equal([]byte(actor), []byte(b.ActorID)) && version >= life.AfterVersion {
		return RecoveryCommitted, nil
	}
	return RecoveryUnknown, identity.UnavailableError{}
}

// RecoverParticipant proves the retained transition, including after later
// transitions. Missing tenant or foreign history is unknown, never success.
func (a *tenantLifecycleAuthority) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	b, reg, life, err := w.FeatureScope(a)
	if ctx == nil || err != nil || tenantLifecycleRecordEvent(reg) == "" || b != a.binding(reg.Operation, b.TenantID, b.CommandID) ||
		life.BeforeVersion == 0 || life.BeforeVersion == ^uint64(0) || life.AfterVersion != life.BeforeVersion+1 {
		return RecoveryUnknown, identity.UnavailableError{}
	}
	return tenantLifecycleEffect(ctx, w, b, life)
}
