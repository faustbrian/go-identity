package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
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
	platformInitializeAction = "identity.platform.catalog.initialize"
	// platformCatalogRecord is the initialize command's plan and audit
	// subject type.
	platformCatalogRecord = "platform_catalog"
)

func platformSetupOperation(action string) identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/authorization", OperationID: action, SchemaID: action + ".native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func platformInitializeOperation() identity.FeatureOperation {
	return platformSetupOperation(platformInitializeAction)
}

// PlatformCatalogSetupConfig selects the deployment-setup owner of the
// platform catalog. Coordinator must set QueryPolicy and AdmissionPolicy;
// they must allow the setup operator, a service account,
// identity.platform.catalog.initialize,
// identity.platform.bootstrap-administrator and
// identity.platform.catalog.upgrade-builtins on resource type
// identity.platform, whose resource ID is a digest of the global authority
// ID, so grant them type-level. Without that the commands' receipts cannot be
// observed and the commands are refused. KeyAuthority derives each initialize
// command identity from the setup tool's idempotency key.
//
// Deploy tooling runs UpgradeBuiltins on every release, after
// InitializeCatalog, not only at first setup: a release that adds a built-in
// action reaches an already seeded catalog only through it. It adds what is
// missing and otherwise writes no revision.
type PlatformCatalogSetupConfig struct {
	Coordinator           CoordinatorConfig
	Audit                 Contributor
	Lifecycle             Contributor
	Catalog               *PlatformCatalog
	ControlPlaneTenantID  identity.TenantID
	PolicyID              string
	AuditRetentionVersion uint64
	KeyAuthority          [32]byte
	Clock                 clock.Clock
	// BootstrapCapability is the SHA-256 of the one-time bootstrap secret
	// the deployment provisioned; zero leaves BootstrapAdministrator
	// disabled.
	BootstrapCapability [32]byte
}

// Format redacts the key authority and the bootstrap capability digest.
func (PlatformCatalogSetupConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PlatformCatalogSetupConfig(redacted)"))
}

// PlatformCatalogSetup owns deployment setup of the platform catalog. Build it
// only in deploy or bootstrap code: the request-serving graph must not hold
// it, and no route may reach it, because it decides no policy.
type PlatformCatalogSetup struct {
	pool   *database.Pool
	domain *Repository
	config PlatformCatalogSetupConfig
}

// NewPlatformCatalogSetup borrows the pool and kernel repository.
func NewPlatformCatalogSetup(pool *database.Pool, domain *Repository, c PlatformCatalogSetupConfig) (*PlatformCatalogSetup, error) {
	if pool == nil || pool.Raw() == nil || domain == nil || c.Catalog == nil || !adminDirectoryID(string(c.ControlPlaneTenantID)) || nilAdminDependency(c.Audit) || nilAdminDependency(c.Lifecycle) || nilAdminDependency(c.Clock) || c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil || !validCommandQueryPolicy(*c.Coordinator.QueryPolicy) || !validCommandQueryPolicy(*c.Coordinator.AdmissionPolicy) || c.PolicyID == "" || c.AuditRetentionVersion == 0 || c.KeyAuthority == ([32]byte{}) {
		return nil, identity.InvalidInputError{Field: "platform_catalog_setup"}
	}
	return &PlatformCatalogSetup{pool: pool, domain: domain, config: c}, nil
}

// PlatformCatalogInitializeRequest seeds the platform catalog once per
// deployment. Operator is the service account that runs deployment setup, and
// IdempotencyKey is the setup tool's own key for this attempt. Administrator
// is the existing, active control-plane user the deployment will make its
// first platform administrator; the command is journaled for that user, as
// bootstrap-administrator's assignment later is, but changes nothing about it.
type PlatformCatalogInitializeRequest struct {
	IdempotencyKey authorization.IdempotencyKey
	Operator       authorization.Subject
	Administrator  identity.UserID
}

// InitializeCatalog seeds the built-in platform.administrator role and its
// statements at policy version 1, inside one original command journaled in
// the control-plane tenant and audited with the operator as its service
// actor. It is a deployment-setup step, not an administrative action: it
// decides no policy, because no catalog exists to decide with yet.
//
// The command is derived from the operator and the request key, so a repeat
// with the same key replays the original snapshot, and a failed attempt is
// retried with a new key. Seeding happens once whatever the key: a catalog
// that already exists is ConflictError. Another operator, who cannot observe
// a command, gets ForbiddenError.
func (s *PlatformCatalogSetup) InitializeCatalog(ctx context.Context, r PlatformCatalogInitializeRequest) (PlatformCatalogSnapshot, error) {
	if s == nil || ctx == nil || r.Operator.Kind != authorization.SubjectServiceAccount || !adminDirectoryID(string(r.Operator.ID)) || !adminDirectoryID(string(r.Administrator)) {
		return PlatformCatalogSnapshot{}, identity.InvalidInputError{Field: "platform_catalog_initialize"}
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	global := s.config.Catalog.c.GlobalAuthorityID
	digest, err := r.IdempotencyKey.Digest(s.config.KeyAuthority[:])
	if err != nil {
		return PlatformCatalogSnapshot{}, identity.InvalidInputError{Field: "platform_idempotency_key"}
	}
	mac := hmac.New(sha256.New, s.config.KeyAuthority[:])
	_, _ = mac.Write([]byte(platformInitializeAction + ".command.v1\x00"))
	for _, part := range []string{global, string(s.config.ControlPlaneTenantID), string(r.Operator.ID), string(r.Administrator)} {
		_, _ = mac.Write([]byte(strconv.Itoa(len(part))))
		_, _ = mac.Write([]byte{0})
		_, _ = mac.Write([]byte(part))
	}
	_, _ = mac.Write(digest[:])
	raw := mac.Sum(nil)[:16]
	raw[0] |= 1
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		return PlatformCatalogSnapshot{}, identity.UnavailableError{}
	}
	q := &platformInitPhase{service: s, operator: identity.ActorID(r.Operator.ID), record: platformCatalogKey(global), action: platformInitializeAction, subject: platformCatalogRecord, event: "identity.platform.catalog.initialized.v1",
		exists: `SELECT EXISTS(SELECT 1 FROM identity.platform_policy_versions WHERE global_authority_id=$1 AND policy_version=1 AND command_id=$2)`}
	q.apply = func(ctx context.Context, w Work) error {
		_, err := s.config.Catalog.InitializePlatformCatalog(ctx, w)
		return err
	}
	q.binding = identity.CommandBinding{CommandID: id, TenantID: s.config.ControlPlaneTenantID, UserID: r.Administrator, ActorID: q.operator, ActorKind: authzv3.SubjectServiceAccount, OperationID: platformInitializeAction, PolicyID: s.config.PolicyID, PolicyVersion: 1, SchemaID: q.operation().SchemaID, SchemaVersion: 1, CorrelationID: string(id), RecordID: q.record}
	q.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: q.binding, Operation: q.operation(), Fields: []identity.FeatureField{
		{Name: "platform.catalog.global-authority", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: global}},
	}})
	if err != nil {
		return PlatformCatalogSnapshot{}, identity.InvalidInputError{Field: "platform_catalog_initialize"}
	}
	var status string
	if err := s.pool.Raw().QueryRow(bounded, `SELECT status FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(s.config.ControlPlaneTenantID), string(r.Administrator)).Scan(&status); err != nil || status != string(identity.StatusActive) {
		return PlatformCatalogSnapshot{}, identity.InvalidInputError{Field: "administrator"}
	}
	if err := q.execute(bounded); err != nil {
		return PlatformCatalogSnapshot{}, err
	}
	return q.committed(bounded)
}

// platformCatalogKey is the initialize command's RecordID and audit subject
// ID: a digest of the global authority ID, which audit subject IDs may refuse.
func platformCatalogKey(global string) string {
	sum := sha256.Sum256([]byte("identity.platform.catalog-key.v1\x00" + global))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// platformInitPhase is one deployment-setup command: catalog initialize or
// administrator bootstrap. apply writes inside the Work; exists reports, in
// recovery, whether the command's own durable row exists.
type platformInitPhase struct {
	service    *PlatformCatalogSetup
	operator   identity.ActorID
	record     string
	action     string
	subject    string
	event      string
	attributes map[string]string
	apply      func(context.Context, Work) error
	// exists is the recovery query over ($1 global, $2 command).
	exists string
	// auditID is the audit record the plan built.
	auditID string
	binding identity.CommandBinding
	command identity.Command
}

func (q *platformInitPhase) operation() identity.FeatureOperation {
	return platformSetupOperation(q.action)
}

func (q *platformInitPhase) recoveryScope(receipts *CommandQueryPolicy) (identity.RecoveryQuery, authzv3.DecisionContext) {
	b := q.binding
	caller := authzv3.DecisionContext{PolicyRevision: authzv3.Revision(receipts.PolicyVersion), CorrelationID: string(b.CommandID), Request: authzv3.Request{Subject: authzv3.Subject{Kind: authzv3.SubjectServiceAccount, ID: authzv3.SubjectID(q.operator)}, Action: authzv3.Action(q.action), Tenant: authzv3.TenantID(b.TenantID), Resource: authzv3.Resource{Type: platformResourceType, ID: authzv3.ResourceID(q.record)}}}
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}, caller
}

func (q *platformInitPhase) execute(ctx context.Context) error {
	s := q.service
	registry, err := NewContributorRegistry([]Contributor{s.domain, q, s.config.Audit, s.config.Lifecycle})
	if err != nil {
		return identity.UnavailableError{}
	}
	coordinator, err := NewCoordinator(s.pool, registry, s.config.Coordinator)
	if err != nil {
		return identity.UnavailableError{}
	}
	query, caller := q.recoveryScope(s.config.Coordinator.AdmissionPolicy)
	admission, err := coordinator.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return q.terminal(ctx, admission.Record, err)
	}
	if !admission.Absent {
		return q.recover(ctx, coordinator, admission.Record)
	}
	//glippy:ignore callee-drops-context -- This closed kernel mutation selects only the synchronous in-memory codec, never the OAuth callback codecs; reservation retains the bounded caller context.
	plan, err := q.plan(coordinator, registry)
	if err != nil {
		return identity.UnavailableError{}
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, q.binding, q.command, plan)
	if reservation == (Reservation{}) && (result.Outcome == identity.CommitOutcomeInProgress || result.Outcome == identity.CommitOutcomeConflict || errors.As(err, new(identity.ConflictError))) {
		observed, observeErr := coordinator.ObserveCommandAdmission(ctx, query, caller)
		if observeErr != nil {
			return q.terminal(ctx, observed.Record, observeErr)
		}
		if !observed.Absent {
			return q.recover(ctx, coordinator, observed.Record)
		}
		return identity.UnknownCommitError{CommandID: q.binding.CommandID}
	}
	if err != nil || reservation == (Reservation{}) {
		return platformFailure(ctx, err)
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.UnknownCommitError{CommandID: q.binding.CommandID}
	}
	//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
	defer func() { _, _ = coordinator.Abort(work, identity.UnavailableError{}) }()
	provisional, err := coordinator.ApplyFeature(ctx, work, q.command)
	if err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		result, err = coordinator.Abort(work, err)
		return q.outcome(ctx, result, err)
	}
	//glippy:ignore callee-drops-context -- Commit uses the original execution deadline; only failure rollback uses Abort's bounded detached cleanup.
	result, err = coordinator.Commit(work, provisional)
	return q.outcome(ctx, result, err)
}

func (q *platformInitPhase) outcome(ctx context.Context, result identity.CommandResult, err error) error {
	switch {
	case result.Outcome == identity.CommitOutcomeConflict || errors.As(err, new(identity.ConflictError)):
		return identity.ConflictError{CommandID: q.binding.CommandID}
	case result.Outcome == identity.CommitOutcomeNotCommitted && (err == nil || errors.As(err, new(identity.UnavailableError))):
		return identity.UnavailableError{}
	// A journaled cancellation is a definite abort; a deadline inside the
	// Work leaves the command pending and stays an unknown commit below.
	case result.Outcome == identity.CommitOutcomeNotCommitted && errors.As(err, new(identity.CancelledError)):
		return identity.CancelledError{}
	case err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding != q.binding || result.Feature == nil || result.Feature.Operation != q.operation() || result.Feature.BeforeVersion != 0 || result.Feature.AfterVersion != 1:
		if errors.As(err, new(identity.NotCommittedError)) {
			return platformFailure(ctx, err)
		}
		return identity.UnknownCommitError{CommandID: q.binding.CommandID}
	}
	return nil
}

// adopt accepts only the exact original command: another operator's
// initialize is a different binding and conflicts.
func (q *platformInitPhase) adopt(record CommandRecord) bool {
	return record.Feature != nil && *record.Feature == q.operation() && record.Binding == q.binding
}

func (q *platformInitPhase) terminal(ctx context.Context, record CommandRecord, err error) error {
	if record.Binding.CommandID != q.binding.CommandID || record.Outcome != identity.CommitOutcomeNotCommitted {
		return platformFailure(ctx, err)
	}
	if !q.adopt(record) {
		return identity.ConflictError{CommandID: q.binding.CommandID}
	}
	return q.outcome(ctx, identity.CommandResult{Binding: record.Binding, Outcome: record.Outcome}, err)
}

func (q *platformInitPhase) recover(ctx context.Context, c *Coordinator, record CommandRecord) error {
	if !q.adopt(record) {
		return identity.ConflictError{CommandID: q.binding.CommandID}
	}
	rq, caller := q.recoveryScope(q.service.config.Coordinator.QueryPolicy)
	recovered, err := c.RecoverFeatureCommand(ctx, rq, caller)
	if recovered.Outcome == identity.CommitOutcomeCommitted && err == nil {
		return nil
	}
	return q.outcome(ctx, recovered, err)
}

// committed returns version 1's snapshot from its immutable history row,
// recorded by this command, never the catalog's later state.
func (q *platformInitPhase) committed(ctx context.Context) (PlatformCatalogSnapshot, error) {
	var version int64
	var digest []byte
	var statements, roles int32
	err := q.service.pool.Raw().QueryRow(ctx, `SELECT policy_version,catalog_digest,statement_count,role_count FROM identity.platform_policy_versions WHERE global_authority_id=$1 AND policy_version=1 AND command_id=$2`, q.service.config.Catalog.c.GlobalAuthorityID, string(q.binding.CommandID)).Scan(&version, &digest, &statements, &roles)
	if err != nil {
		return PlatformCatalogSnapshot{}, identity.UnknownCommitError{CommandID: q.binding.CommandID}
	}
	return platformSnapshot(version, digest, statements, roles)
}

func (q *platformInitPhase) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/authorization/postgres", ContractID: q.action, Version: 1}
}

func (q *platformInitPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{q.operation()}
}

func (q *platformInitPhase) lifecycle() LifecyclePlan {
	return LifecyclePlan{EventType: q.event, BeforeVersion: 0, AfterVersion: 1}
}

func (q *platformInitPhase) ValidateFeatureCommand(command identity.Command, plan CommandPlan) error {
	invalid := identity.InvalidInputError{Field: "platform_setup_command"}
	if q == nil || q.service == nil || command != q.command {
		return invalid
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != q.binding || spec.Operation != q.operation() {
		return invalid
	}
	feature := FeatureRegistration{Contributor: q.Descriptor(), Operation: q.operation()}
	lifecycle := q.lifecycle()
	if plan.SubjectType != q.subject || plan.Feature == nil || *plan.Feature != feature || plan.Lifecycle == nil || *plan.Lifecycle != lifecycle || len(plan.Audits) != 1 {
		return invalid
	}
	if a := plan.Audits[0]; a.EventType != q.action || a.RetentionClass != "protected" || a.RetentionPolicyVersion != q.service.config.AuditRetentionVersion {
		return invalid
	}
	return nil
}

func (q *platformInitPhase) plan(c *Coordinator, registry *ContributorRegistry) (CommandPlan, error) {
	b := q.binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return CommandPlan{}, err
	}
	attributes := map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": q.subject, "aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected", "platform.global_authority_id": q.service.config.Catalog.c.GlobalAuthorityID}
	for name, value := range q.attributes {
		attributes[name] = value
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: q.service.config.Clock.Now().UTC().Truncate(time.Microsecond), Action: q.action, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed", Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: q.subject, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: attributes})
	if err != nil {
		return CommandPlan{}, err
	}
	q.auditID = record.ID()
	digest, err := FeatureAuditBindingDigest(b, q.operation(), q.subject, record)
	if err != nil {
		return CommandPlan{}, err
	}
	lifecycle := q.lifecycle()
	return c.PrepareCommandPlan(b, q.command, CommandPlan{Contributors: registry.Descriptors(), SubjectType: q.subject, Feature: &FeatureRegistration{Contributor: q.Descriptor(), Operation: q.operation()}, Lifecycle: &lifecycle, Audits: []AuditPlan{{EventType: q.action, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: q.service.config.AuditRetentionVersion, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
}

func (q *platformInitPhase) check(ctx context.Context, w Work, command identity.Command, applying bool) error {
	b, feature, _, err := w.FeatureScope(q)
	if err != nil || command != q.command || b != q.binding || feature.Operation != q.operation() {
		return identity.ForbiddenError{}
	}
	if applying {
		return w.RequireFeatureCommand(ctx, q, command)
	}
	return nil
}

// ApplyFeature runs the setup command's writes at top level.
func (q *platformInitPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := q.check(ctx, w, command, true); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := q.apply(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: q.operation(), BeforeVersion: 0, AfterVersion: 1}, nil
}

func (q *platformInitPhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	return q.check(ctx, w, command, false)
}

func (q *platformInitPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	b, feature, _, err := w.FeatureScope(q)
	if err != nil || feature.Operation != q.operation() {
		return RecoveryUnknown, identity.InvalidInputError{Field: "platform_setup_recovery"}
	}
	rows, err := w.Query(ctx, q.exists, q.service.config.Catalog.c.GlobalAuthorityID, string(b.CommandID))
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
