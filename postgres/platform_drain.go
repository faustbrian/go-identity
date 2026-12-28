package postgres

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const (
	// platformDrainAction rewrites one user's direct assignment for a platform
	// delete. It is not a role set: it can only drop the deleted item, or put
	// the deletion's recorded replacement role in its place.
	platformDrainAction = "identity.platform.catalog-drain"
	// platformDrainBatch bounds the users one delete step rewrites.
	platformDrainBatch = 100
)

func platformDrainOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/authorization", OperationID: platformDrainAction, SchemaID: platformDrainAction + ".native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// platformDrainOutcome is one delete step's drain batch.
type platformDrainOutcome struct {
	rewritten int
	blocked   map[identity.TenantID]bool
	block     PlatformDrainBlock
}

// PlatformDrainBlock is a reason that blocks every holder of a delete, not
// one user.
type PlatformDrainBlock uint8

const (
	// PlatformDrainBlockNone means no global block applied.
	PlatformDrainBlockNone PlatformDrainBlock = iota
	// PlatformDrainBlockReplacementRetired means the recorded replacement
	// role is absent or retiring. Catalog deletes refuse to retire a role an
	// unfinished delete names as its replacement, so this only follows a
	// change outside the platform owners.
	PlatformDrainBlockReplacementRetired
	// PlatformDrainBlockReceiptPolicy means the receipt policy refused the
	// platform actor the drain action: a deployment configuration error,
	// returned with ErrPlatformDrainReceiptPolicy.
	PlatformDrainBlockReceiptPolicy
)

// ErrPlatformDrainReceiptPolicy marks a drain command the platform actor could
// not observe: the deployment's receipt policy refused it, which must allow
// the platform actor identity.platform.catalog-drain on identity.user in
// every tenant, or the command is otherwise unobservable. It is also an
// identity.UnavailableError.
var ErrPlatformDrainReceiptPolicy = errors.New("identity: receipt policy refused or command unobservable")

type platformConfigurationError struct{ cause error }

func (e platformConfigurationError) Error() string { return e.cause.Error() }
func (e platformConfigurationError) Unwrap() []error {
	return []error{identity.UnavailableError{}, e.cause}
}

// drain rewrites up to platformDrainBatch holders of a retiring item, in
// tenant and user order. Its authority is the deletion's start row and the
// identity.platform decision the delete step already made at p.revision; it
// never decides on, or requires, a user in the holder's tenant. A holder
// refused definitely, such as one changed concurrently, is counted as
// blocked and the batch continues; anything not definite stops the batch.
func (s *PlatformCatalogService) drain(ctx context.Context, p *platformPhase, d platformDeletion, start identity.CommandID) (platformDrainOutcome, error) {
	out := platformDrainOutcome{blocked: map[identity.TenantID]bool{}}
	column := "role_ids"
	if d.kind == "statement" {
		column = "statement_ids"
	}
	// column is one of two constants, never caller input.
	rows, err := s.pool.Raw().Query(ctx, `SELECT tenant_id,user_id FROM identity.user_role_assignments WHERE `+column+` @> jsonb_build_array($1::text) ORDER BY tenant_id COLLATE "C",user_id COLLATE "C" LIMIT $2`, d.id, platformDrainBatch)
	if err != nil {
		return out, platformFailure(ctx, err)
	}
	type holder struct {
		tenant identity.TenantID
		user   identity.UserID
	}
	var holders []holder
	for rows.Next() {
		var tenant, user string
		if err := rows.Scan(&tenant, &user); err != nil {
			rows.Close()
			return out, identity.UnavailableError{}
		}
		holders = append(holders, holder{identity.TenantID(tenant), identity.UserID(user)})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, platformFailure(ctx, err)
	}
	if d.replacement != "" {
		var retiring bool
		err := s.pool.Raw().QueryRow(ctx, `SELECT retiring FROM identity.platform_roles WHERE global_authority_id=$1 AND role_id=$2`, s.config.Catalog.c.GlobalAuthorityID, d.replacement).Scan(&retiring)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && retiring {
			out.block = PlatformDrainBlockReplacementRetired
			return out, nil
		}
		if err != nil {
			return out, platformFailure(ctx, err)
		}
	}
	// Each holder is an independent command: one that is refused, unknown or
	// briefly unavailable is counted as blocked and the batch goes on. The
	// batch stops, returning its progress with the error, on cancellation, a
	// moved or inactive platform actor, a receipt policy gap, or a second
	// consecutive outage.
	unavailable := 0
	for _, h := range holders {
		if err := ctx.Err(); err != nil {
			return out, platformFailure(ctx, err)
		}
		// The platform actor's authority is fenced before every holder, as
		// the delete step's decision relied on it.
		version, status, err := s.readActor(ctx, p.actor)
		if err != nil {
			return out, platformFailure(ctx, err)
		}
		if status != string(identity.StatusActive) {
			return out, identity.ForbiddenError{}
		}
		if version != p.actorVersion {
			return out, platformMovedError{conflict: identity.ConflictError{}, cause: ErrPlatformActorMoved}
		}
		err = s.drainUser(ctx, p, d, start, h.tenant, h.user)
		switch {
		case err == nil:
			out.rewritten++
			unavailable = 0
			continue
		case errors.Is(err, ErrPlatformDrainReceiptPolicy):
			out.block = PlatformDrainBlockReceiptPolicy
			return out, err
		case errors.Is(err, ErrPlatformSessionRefused):
			// The caller's own session failed: no holder can proceed.
			return out, err
		case ctx.Err() != nil:
			return out, platformFailure(ctx, err)
		case errors.As(err, new(identity.UnavailableError)):
			unavailable++
			if unavailable > 1 {
				out.blocked[h.tenant] = true
				return out, identity.UnavailableError{}
			}
		case errors.As(err, new(identity.ConflictError)) || errors.As(err, new(identity.ForbiddenError)) || errors.As(err, new(identity.UnknownCommitError)):
			unavailable = 0
		default:
			return out, err
		}
		out.blocked[h.tenant] = true
	}
	return out, nil
}

// drainUser rewrites one holder through its own original command in the
// holder's tenant, with the same history row, audit record, lifecycle event
// and authority version advance as an administrator's role set.
func (s *PlatformCatalogService) drainUser(ctx context.Context, p *platformPhase, d platformDeletion, start identity.CommandID, tenant identity.TenantID, user identity.UserID) error {
	var version, status, roles, statements string
	err := s.pool.Raw().QueryRow(ctx, adminAssignmentReadSQL, string(tenant), string(user)).Scan(&version, &status, &roles, &statements)
	if err != nil {
		return platformFailure(ctx, err)
	}
	expected, err := strconv.ParseUint(version, 10, 64)
	before, decodeErr := decodeAdminAssignment(roles, statements)
	if err != nil || expected == 0 || expected == ^uint64(0) || decodeErr != nil {
		return identity.UnavailableError{}
	}
	return s.rewriteHolder(ctx, p, d, start, tenant, user, expected, before)
}

// rewriteHolder rewrites one holder whose assignment was read as before at
// authority version expected; its Work refuses the rewrite if either moved.
func (s *PlatformCatalogService) rewriteHolder(ctx context.Context, p *platformPhase, d platformDeletion, start identity.CommandID, tenant identity.TenantID, user identity.UserID, expected uint64, before adminAssignment) error {
	rewrite := &adminRewrite{role: authorization.RoleID(d.id), replacement: authorization.RoleID(d.replacement)}
	if d.kind == "statement" {
		rewrite = &adminRewrite{statement: authorization.StatementID(d.id)}
	}
	q := &platformDrainPhase{service: s, deletion: d, start: start, rewrite: rewrite, tenant: tenant, target: user, actor: p.actor, expected: expected, revision: p.revision, before: before, after: rewrite.apply(before)}
	id, err := q.commandID()
	if err != nil {
		return err
	}
	afterRoles, afterStatements, err := q.after.wire()
	if err != nil {
		return identity.UnavailableError{}
	}
	q.binding = identity.CommandBinding{CommandID: id, TenantID: tenant, UserID: user, ActorID: identity.ActorID(p.actor), ActorKind: authzv3.SubjectUser, OperationID: platformDrainAction, PolicyID: s.config.PolicyID, PolicyVersion: uint64(p.revision), SchemaID: platformDrainOperation().SchemaID, SchemaVersion: 1, CorrelationID: string(start), RecordID: string(user)}
	q.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: q.binding, Operation: platformDrainOperation(), Fields: []identity.FeatureField{
		{Name: "platform.drain.removed", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: rewrite.key()}},
		{Name: "platform.drain.deletion", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(start)}},
		{Name: "platform.drain.roles", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: afterRoles}},
		{Name: "platform.drain.statements", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: afterStatements}},
		{Name: "platform.drain.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: expected}},
		{Name: "platform.catalog.policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(p.revision)}},
	}})
	if err != nil {
		return identity.InvalidInputError{Field: "platform_drain_command"}
	}
	return q.execute(ctx)
}

type platformDrainPhase struct {
	service  *PlatformCatalogService
	deletion platformDeletion
	// start is the deletion's start command, which carries its authority.
	start    identity.CommandID
	rewrite  *adminRewrite
	tenant   identity.TenantID
	target   identity.UserID
	actor    identity.UserID
	expected uint64
	revision authorization.Revision
	before   adminAssignment
	after    adminAssignment
	binding  identity.CommandBinding
	command  identity.Command
}

// commandID is a fresh command per attempt. The rewrite is fenced in its
// Work by the user's authority version and assignment, so an attempt after
// an earlier one committed conflicts instead of applying twice, and an
// attempt refused inside its Work, such as by a session recheck, never
// blocks a later one for the same user.
func (q *platformDrainPhase) commandID() (identity.CommandID, error) {
	return identity.NewCommandID()
}

func (q *platformDrainPhase) recoveryScope(receipts *CommandQueryPolicy) (identity.RecoveryQuery, authzv3.DecisionContext) {
	b := q.binding
	caller := authzv3.DecisionContext{PolicyRevision: authzv3.Revision(receipts.PolicyVersion), CorrelationID: string(b.CommandID), Request: authzv3.Request{Subject: authzv3.Subject{Kind: authzv3.SubjectUser, ID: authzv3.SubjectID(q.actor)}, Action: authzv3.Action(platformDrainAction), Tenant: authzv3.TenantID(q.tenant), Resource: authzv3.Resource{Type: "identity.user", ID: authzv3.ResourceID(q.target)}}}
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}, caller
}

// execute returns nil once the user's rewrite is committed, by this call or
// by the original command a retry observed.
func (q *platformDrainPhase) execute(ctx context.Context) error {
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
	if errors.As(err, new(identity.ForbiddenError)) {
		// Observation is refused only by the receipt policy: a deployment
		// configuration error, never a per-user block.
		return platformConfigurationError{cause: ErrPlatformDrainReceiptPolicy}
	}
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

func (q *platformDrainPhase) outcome(ctx context.Context, result identity.CommandResult, err error) error {
	var typed TypedFeatureFailureError
	switch {
	case errors.As(err, &typed) && typed.Code == FeatureFailurePlatformSessionRefused:
		return platformSessionRefusedError{}
	case errors.As(err, new(identity.ForbiddenError)):
		return identity.ForbiddenError{}
	case result.Outcome == identity.CommitOutcomeConflict || errors.As(err, new(identity.ConflictError)):
		return identity.ConflictError{CommandID: q.binding.CommandID}
	case result.Outcome == identity.CommitOutcomeNotCommitted && (err == nil || errors.As(err, new(identity.UnavailableError))):
		return identity.UnavailableError{}
	case result.Outcome == identity.CommitOutcomeNotCommitted && errors.As(err, new(identity.CancelledError)):
		return identity.CancelledError{}
	case err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding != q.binding || result.Feature == nil || result.Feature.Operation != platformDrainOperation() || result.Feature.BeforeVersion != q.expected || result.Feature.AfterVersion != q.expected+1:
		if errors.As(err, new(identity.NotCommittedError)) {
			return platformFailure(ctx, err)
		}
		return identity.UnknownCommitError{CommandID: q.binding.CommandID}
	}
	return nil
}

// adopt binds q to the original command a retry observed, replaying it at its
// bound policy version.
func (q *platformDrainPhase) adopt(record CommandRecord) bool {
	original := record.Binding
	original.PolicyVersion = q.binding.PolicyVersion
	if record.Feature == nil || *record.Feature != platformDrainOperation() || original != q.binding || record.Binding.PolicyVersion == 0 {
		return false
	}
	q.binding, q.revision = record.Binding, authorization.Revision(record.Binding.PolicyVersion)
	return true
}

func (q *platformDrainPhase) terminal(ctx context.Context, record CommandRecord, err error) error {
	if record.Binding.CommandID != q.binding.CommandID || record.Outcome != identity.CommitOutcomeNotCommitted {
		return platformFailure(ctx, err)
	}
	if !q.adopt(record) {
		return identity.ConflictError{CommandID: q.binding.CommandID}
	}
	return q.outcome(ctx, identity.CommandResult{Binding: record.Binding, Outcome: record.Outcome}, err)
}

func (q *platformDrainPhase) recover(ctx context.Context, c *Coordinator, record CommandRecord) error {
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

func (*platformDrainPhase) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/authorization/postgres", ContractID: platformDrainAction, Version: 1}
}

func (*platformDrainPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{platformDrainOperation()}
}

func (q *platformDrainPhase) lifecycle() LifecyclePlan {
	return LifecyclePlan{EventType: adminUserRoleSetEvent, BeforeVersion: q.expected, AfterVersion: q.expected + 1}
}

func (q *platformDrainPhase) ValidateFeatureCommand(command identity.Command, plan CommandPlan) error {
	invalid := identity.InvalidInputError{Field: "platform_drain_command"}
	if q == nil || q.service == nil || command != q.command {
		return invalid
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != q.binding || spec.Operation != platformDrainOperation() || q.expected == ^uint64(0) {
		return invalid
	}
	feature := FeatureRegistration{Contributor: q.Descriptor(), Operation: platformDrainOperation()}
	lifecycle := q.lifecycle()
	if plan.SubjectType != adminUserRoleSetRecord || plan.Feature == nil || *plan.Feature != feature || plan.Lifecycle == nil || *plan.Lifecycle != lifecycle || len(plan.Audits) != 1 {
		return invalid
	}
	if a := plan.Audits[0]; a.EventType != platformDrainAction || a.RetentionClass != "protected" || a.RetentionPolicyVersion != q.service.config.AuditRetentionVersion {
		return invalid
	}
	return nil
}

func (q *platformDrainPhase) plan(c *Coordinator, registry *ContributorRegistry) (CommandPlan, error) {
	b := q.binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return CommandPlan{}, err
	}
	attributes := map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": adminUserRoleSetRecord, "aggregate.before_version": strconv.FormatUint(q.expected, 10), "aggregate.after_version": strconv.FormatUint(q.expected+1, 10), "retention.class": "protected",
		"admin.role-set.role_count": strconv.Itoa(len(q.after.roles)), "admin.role-set.statement_count": strconv.Itoa(len(q.after.statements)), "admin.role-set.assignment_digest": q.after.digest(), "admin.role-set.cause": "platform-delete",
		"platform.global_authority_id": q.service.config.Catalog.c.GlobalAuthorityID, "platform.delete.start_command": string(q.start), "platform.delete.kind": q.deletion.kind}
	if q.deletion.kind == "role" {
		attributes["platform.role.id"] = q.deletion.id
		if q.deletion.replacement != "" {
			attributes["platform.role.replacement"] = q.deletion.replacement
		}
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: q.service.config.Clock.Now().UTC().Truncate(time.Microsecond), Action: platformDrainAction, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed", Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: adminUserRoleSetRecord, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: attributes})
	if err != nil {
		return CommandPlan{}, err
	}
	digest, err := FeatureAuditBindingDigest(b, platformDrainOperation(), adminUserRoleSetRecord, record)
	if err != nil {
		return CommandPlan{}, err
	}
	lifecycle := q.lifecycle()
	return c.PrepareCommandPlan(b, q.command, CommandPlan{Contributors: registry.Descriptors(), SubjectType: adminUserRoleSetRecord, Feature: &FeatureRegistration{Contributor: q.Descriptor(), Operation: platformDrainOperation()}, Lifecycle: &lifecycle, Audits: []AuditPlan{{EventType: platformDrainAction, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: q.service.config.AuditRetentionVersion, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
}

func (q *platformDrainPhase) check(ctx context.Context, w Work, command identity.Command, applying bool) error {
	b, feature, _, err := w.FeatureScope(q)
	if err != nil || command != q.command || b != q.binding || feature.Operation != platformDrainOperation() {
		return identity.ForbiddenError{}
	}
	if applying {
		return w.RequireFeatureCommand(ctx, q, command)
	}
	return nil
}

// ApplyFeature holds the catalog revision FOR SHARE, the same lock an admin
// role set takes first, then checks the drain authority and the user under
// the user's row lock, and writes the rewritten assignment, its update row
// and the user's authority advance.
func (q *platformDrainPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := q.check(ctx, w, command, true); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := runPlatformAdmission(ctx, w, q, command, q.deletion.admit); err != nil {
		return identity.FeatureReceipt{}, err
	}
	conflict := identity.ConflictError{CommandID: q.binding.CommandID}
	catalog := q.service.config.Catalog
	global := catalog.c.GlobalAuthorityID
	if err := catalog.lockRevision(ctx, w, q.revision, false); errors.Is(err, authorization.ErrRevisionConflict) {
		return identity.FeatureReceipt{}, conflict
	} else if err != nil {
		return identity.FeatureReceipt{}, err
	}
	// The authority: an unfinished deletion this start command began, that
	// no later delete of the item superseded (a cancel leaves its start
	// unfinished), whose item is still retiring. Nothing else lets this
	// operation write.
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity.platform_deletion_starts s WHERE s.global_authority_id=$1 AND s.kind=$2 AND s.item_id=$3 AND s.from_version=$4 AND s.command_id=$5 AND s.replacement IS NOT DISTINCT FROM NULLIF($6,'') AND NOT EXISTS(SELECT 1 FROM identity.platform_deletion_finishes f WHERE f.global_authority_id=s.global_authority_id AND f.kind=s.kind AND f.item_id=s.item_id AND f.from_version=s.from_version) AND NOT EXISTS(SELECT 1 FROM identity.platform_deletion_starts n WHERE n.global_authority_id=s.global_authority_id AND n.kind=s.kind AND n.item_id=s.item_id AND n.from_version>s.from_version))`, global, q.deletion.kind, q.deletion.id, int64(q.deletion.from), string(q.start), q.deletion.replacement)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	var authorized bool
	if !rows.Next() || rows.Scan(&authorized) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	rows.Close()
	if !authorized {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	roles, statements := q.rewrite.roles(), q.rewrite.statements()
	retiringRoles, retiringStatements, err := catalog.Retiring(ctx, w, q.revision, roles, statements)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if !slices.Equal(retiringRoles, roles) || !slices.Equal(retiringStatements, statements) {
		return identity.FeatureReceipt{}, conflict
	}
	if q.rewrite.replacement != "" {
		// The replacement's own row is held FOR SHARE as well, so it cannot be
		// marked retiring or removed before this rewrite commits.
		locked, err := w.Query(ctx, `SELECT retiring FROM identity.platform_roles WHERE global_authority_id=$1 AND role_id=$2 FOR SHARE`, global, string(q.rewrite.replacement))
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		var replacementRetiring bool
		present := locked.Next() && locked.Scan(&replacementRetiring) == nil
		locked.Close()
		if err := locked.Err(); err != nil {
			return identity.FeatureReceipt{}, err
		}
		if !present || replacementRetiring {
			return identity.FeatureReceipt{}, conflict
		}
		replacement := []authorization.RoleID{q.rewrite.replacement}
		known, err := catalog.ContainsAssignment(ctx, w, q.revision, replacement, nil)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		retiring, _, err := catalog.Retiring(ctx, w, q.revision, replacement, nil)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if !known || len(retiring) != 0 {
			return identity.FeatureReceipt{}, conflict
		}
	}
	tenant := string(q.tenant)
	version, _, err := lockAdminUser(ctx, w, tenant, q.target)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	current, err := readAdminAssignment(ctx, w, tenant, q.target)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	// The user must be unchanged since the batch read it and still hold the
	// item; the rewrite then removes or replaces exactly that ID.
	after := q.rewrite.apply(current)
	holds := len(roles) > 0 && !adminAdds(current.roles, roles) || len(statements) > 0 && !adminAdds(current.statements, statements)
	if version != q.expected || !holds || !slices.Equal(current.roles, q.before.roles) || !slices.Equal(current.statements, q.before.statements) || !slices.Equal(after.roles, q.after.roles) || !slices.Equal(after.statements, q.after.statements) {
		return identity.FeatureReceipt{}, conflict
	}
	roleWire, statementWire, err := q.after.wire()
	if err != nil {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	now := q.service.config.Clock.Now().UTC().Truncate(time.Microsecond)
	if _, err := w.Exec(ctx, `UPDATE identity.user_role_assignments SET role_ids=$3::jsonb,statement_ids=$4::jsonb,updated_at=$5 WHERE tenant_id=$1 AND user_id=$2`, tenant, string(q.target), roleWire, statementWire, now); err != nil {
		return identity.FeatureReceipt{}, err
	}
	next := strconv.FormatUint(q.expected+1, 10)
	if _, err := w.Exec(ctx, `INSERT INTO identity.user_role_assignment_updates(command_id,tenant_id,user_id,actor_id,authority_version,role_ids,statement_ids,committed_at) VALUES($1,$2,$3,$4,$5::numeric,$6::jsonb,$7::jsonb,$8)`, string(q.binding.CommandID), tenant, string(q.target), string(q.actor), next, roleWire, statementWire, now); err != nil {
		return identity.FeatureReceipt{}, err
	}
	count, err := w.Exec(ctx, `UPDATE identity.users SET authority_version=authority_version+1,version=version+1 WHERE tenant_id=$1 AND user_id=$2 AND authority_version=$3::numeric`, tenant, string(q.target), strconv.FormatUint(q.expected, 10))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, conflict
	}
	return identity.FeatureReceipt{Operation: platformDrainOperation(), BeforeVersion: q.expected, AfterVersion: q.expected + 1}, nil
}

func (q *platformDrainPhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	return q.check(ctx, w, command, false)
}

func (q *platformDrainPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	b, feature, _, err := w.FeatureScope(q)
	if err != nil || feature.Operation != platformDrainOperation() {
		return RecoveryUnknown, identity.InvalidInputError{Field: "platform_drain_recovery"}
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
