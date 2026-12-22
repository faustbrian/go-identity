package postgres

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
)

// HIBPCacheResetExecutorConfig selects the exact authenticated service caller,
// immutable provisioned profile and existing native command/audit/outbox owners.
// No request field may replace this trusted composition. All dependencies remain
// borrowed, bounded and concurrent-safe; construction performs no IO.
type HIBPCacheResetExecutorConfig struct {
	Pool                   *database.Pool
	Authority              *HIBPCacheResetAuthority
	Audit                  kernel.AuditContributor
	Lifecycle              kernel.LifecycleContributor
	Coordinator            kernel.CoordinatorConfig
	Caller                 authorization.DecisionContext
	RetentionPolicyVersion uint64
	// GlobalAuthorityID names the deployment's kernel directory authority. A
	// reset requires the profile tenant to be present and enabled there, both
	// at Prepare and again inside Work.
	GlobalAuthorityID string
}

// HIBPCacheResetExecutor composes the existing Coordinator only. Prepare owns
// original intent allocation; Execute and Recover cannot invent replacement IDs.
// It touches no provider/cache. CurrentReset is the distinct current-consumer
// read; historical committed metadata alone cannot authorize physical reset.
type HIBPCacheResetExecutor struct {
	pool        *database.Pool
	authority   *HIBPCacheResetAuthority
	coordinator *kernel.Coordinator
	registry    *kernel.ContributorRegistry
	actor       *authority.AuthorityStore
	caller      authorization.DecisionContext
	directory   *kernel.Repository
	global      string
	retention   uint64
	timeout     time.Duration
}

// NewHIBPCacheResetExecutor validates composition without provisioning or IO.
// The same outbox participant must explicitly support canonical HIBP reset;
// a legacy contributor cannot downgrade this profile to metadata-only JSON.
func NewHIBPCacheResetExecutor(c HIBPCacheResetExecutorConfig) (*HIBPCacheResetExecutor, error) {
	if c.Pool == nil || c.Pool.Raw() == nil || c.Authority == nil || c.Authority.schema == "" || c.RetentionPolicyVersion == 0 || c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil {
		return nil, risk.ErrInvalidPolicy
	}
	a, r := c.Authority.config, c.Caller.Request
	if (kernel.DirectoryAuthorityQuery{GlobalAuthorityID: c.GlobalAuthorityID, TenantID: a.TenantID}).Validate() != nil {
		return nil, risk.ErrInvalidPolicy
	}
	if r.Subject.Kind != authorization.SubjectServiceAccount || r.Tenant != authorization.TenantID(a.TenantID) ||
		r.Action != authorization.Action(identity.HIBPCacheResetOperation().OperationID) || r.Resource.Type != kernel.HIBPConfigurationResource ||
		r.Resource.ID != authorization.ResourceID(a.ProfileID) || uint64(c.Caller.PolicyRevision) != a.PolicyVersion ||
		c.Coordinator.QueryPolicy.PolicyVersion != a.PolicyVersion || c.Coordinator.AdmissionPolicy.PolicyVersion != a.PolicyVersion {
		return nil, risk.ErrInvalidPolicy
	}
	if _, err := identity.ParseSubjectID(string(r.Subject.ID)); err != nil {
		return nil, risk.ErrInvalidPolicy
	}
	canonical, ok := c.Lifecycle.(kernel.CanonicalHIBPCacheResetLifecycleContributor)
	if !ok || canonical.CanonicalHIBPCacheResetLifecycleSchema() != identity.LifecycleHIBPCacheResetV1 {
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
	coord, err := kernel.NewCoordinator(c.Pool, registry, c.Coordinator)
	if err != nil {
		return nil, err
	}
	actor, err := authority.NewAuthorityStore(c.Pool.Raw(), a.MaximumDuration)
	if err != nil {
		return nil, err
	}
	return &HIBPCacheResetExecutor{pool: c.Pool, authority: c.Authority, coordinator: coord, registry: registry, actor: actor, caller: c.Caller.Clone(), directory: domain, global: c.GlobalAuthorityID, retention: c.RetentionPolicyVersion, timeout: c.Coordinator.MaximumDuration}, nil
}

func (e *HIBPCacheResetExecutor) binding(id identity.CommandID) identity.CommandBinding {
	op, a, r := identity.HIBPCacheResetOperation(), e.authority.config, e.caller.Request
	return identity.CommandBinding{CommandID: id, TenantID: a.TenantID, ActorID: identity.ActorID(r.Subject.ID), ActorKind: r.Subject.Kind, RecordID: string(a.ProfileID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: a.PolicyID, PolicyVersion: a.PolicyVersion, CorrelationID: string(id)}
}

func hibpResetRecoveryQuery(b identity.CommandBinding) identity.RecoveryQuery {
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, ActorID: b.ActorID, ActorKind: b.ActorKind, RecordID: b.RecordID, OperationID: b.OperationID}
}

func (e *HIBPCacheResetExecutor) actorScope() authority.AuthorityScope {
	return authority.AuthorityScope{TenantID: authorization.TenantID(e.authority.config.TenantID), PolicyNamespace: e.authority.config.AuthorityNamespace, SubjectID: e.caller.Request.Subject.ID}
}

func (e *HIBPCacheResetExecutor) currentVersion(ctx context.Context) (uint64, error) {
	var text string
	err := e.pool.Raw().QueryRow(ctx, `SELECT revision::text FROM `+e.authority.schema+`.hibp_cache_profiles WHERE tenant_id=$1 AND profile_id=$2 AND configuration_version=$3 AND policy_id=$4 AND policy_version=$5::text::numeric AND authority_namespace=$6`, e.authority.profileArgs()...).Scan(&text)
	if err != nil {
		return 0, risk.ErrEvidenceUnavailable
	}
	version, err := strconv.ParseUint(text, 10, 64)
	if err != nil || version == 0 {
		return 0, risk.ErrEvidenceUnavailable
	}
	return version, nil
}

// Prepare checks actual current authorization, absence of original command
// history, provisioned revision and service epoch before allocating the event.
// Retain the returned command; an existing attempt requires recovery, not renewal.
func (e *HIBPCacheResetExecutor) Prepare(ctx context.Context, id identity.CommandID, expected uint64) (identity.Command, error) {
	if ctx == nil || e == nil || e.coordinator == nil || expected == 0 || expected == ^uint64(0) {
		return identity.Command{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	b := e.binding(id)
	observed, err := e.coordinator.ObserveCommandAdmission(ctx, hibpResetRecoveryQuery(b), e.caller)
	if err != nil {
		return identity.Command{}, err
	}
	if !observed.Absent {
		return identity.Command{}, identity.ConflictError{}
	}
	version, err := e.currentVersion(ctx)
	if err != nil {
		return identity.Command{}, err
	}
	if version != expected {
		return identity.Command{}, identity.ConflictError{}
	}
	actor, err := e.actor.Get(ctx, e.actorScope())
	if err != nil {
		return identity.Command{}, err
	}
	directory, err := currentHIBPDirectory(ctx, e.directory, e.global, b.TenantID)
	if err != nil {
		return identity.Command{}, err
	}
	return e.authority.PrepareReset(b, expected, actor.Version, directory)
}

// Execute preserves original reservation, fingerprint, current-policy and
// native Work semantics. Every terminal retry compares the exact original
// intent before returning historical metadata; it never clears a cache itself.
func (e *HIBPCacheResetExecutor) Execute(ctx context.Context, c identity.Command) (identity.CommandResult, error) {
	if ctx == nil || e == nil || e.coordinator == nil {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	// The command must name this executor's own directory authority; a
	// foreign deployment's admission cannot be executed here.
	s, _, _, _, directory, err := e.authority.decodeDirectory(c)
	if err != nil || s.Binding != e.binding(s.Binding.CommandID) || directory.Query.GlobalAuthorityID != e.global {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	observed, admissionErr := e.coordinator.ObserveCommandAdmission(ctx, hibpResetRecoveryQuery(s.Binding), e.caller)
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
	defer func() {
		// Best-effort terminal cleanup is inert after Commit or explicit Abort;
		// it must not replace the authoritative result already being returned.
		_, _ = e.coordinator.Abort(w, identity.UnavailableError{})
	}()
	result, err = e.coordinator.ApplyFeature(ctx, w, c)
	if err != nil {
		return e.coordinator.Abort(w, err)
	}
	return e.coordinator.Commit(w, result)
}

// Recover observes original durable outcome under current query authorization.
// It performs no preparation, mutation or new event allocation. Its committed
// result can be historical; only CurrentReset performs current-consumer admission.
func (e *HIBPCacheResetExecutor) Recover(ctx context.Context, id identity.CommandID) (identity.CommandResult, error) {
	if ctx == nil || e == nil || e.coordinator == nil {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	return e.coordinator.RecoverFeatureCommand(ctx, hibpResetRecoveryQuery(e.binding(id)), e.caller)
}

func (e *HIBPCacheResetExecutor) plan(c identity.Command) (kernel.CommandPlan, error) {
	s, event, _, before, err := e.authority.decode(c)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	b := s.Binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	// This pure seed claims no occurrence time. Work supplies original primary
	// UTC occurrence/ID; the existing binding digest excludes those generated fields.
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Unix(0, 0).UTC(), Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "hibp_configuration", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "hibp_configuration", "aggregate.id": b.RecordID,
			"aggregate.before_version": strconv.FormatUint(before, 10), "aggregate.after_version": strconv.FormatUint(before+1, 10), "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, s.Operation, "hibp_configuration", seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	reg := kernel.HIBPCacheResetRegistration()
	return e.coordinator.PrepareCommandPlan(b, c, kernel.CommandPlan{Contributors: e.registry.Descriptors(), SubjectType: "hibp_configuration", Feature: &reg,
		Lifecycle: &kernel.LifecyclePlan{EventType: string(identity.LifecycleHIBPCacheResetV1), BeforeVersion: before, AfterVersion: before + 1, CanonicalEventID: event},
		Audits:    []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: e.retention, RetentionClass: "protected", BindingDigest: digest}}})
}
