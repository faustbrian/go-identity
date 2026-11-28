package impersonationpostgres

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

const grantSubject = "impersonation"

// An invocation is immutable once returned by Prepare. Recovery registers a
// fresh phase with no session, plaintext or prepared command to restore.
type approvalPhase struct {
	service           *Service
	binding           identity.CommandBinding
	actor             authenticatedActor
	original          originalRequest
	target            identity.User
	observed          grantRecord
	configurableGrant *configurableGrantRecord
	payload           []byte
	reason            impersonation.Reason
	approver          approvalParticipant
	start             *activationIntent
	revoke            *revocationIntent
	deny              *denialIntent
	stop              *stopIntent
	keyed             *keyedStartInvocation
	keyedRequest      *keyedRequestInvocation
	keyedApproval     *keyedApprovalInvocation
	keyedDirectStart  *keyedDirectStartInvocation
	command           identity.Command
	counters          kernel.CommandCounterPlan
	audit             kernel.AuditPlan
}

var _ kernel.FeatureCommitContributor = (*approvalPhase)(nil)

func (*approvalPhase) Descriptor() kernel.ContributorDescriptor { return approvalDescriptor }

func (p *approvalPhase) FeatureOperations() []identity.FeatureOperation {
	request, _ := approvalOperation(requestAction)
	approve, _ := approvalOperation(approveAction)
	operations := []identity.FeatureOperation{request, approve}
	if p.service.denial {
		deny, _ := approvalOperation(denyAction)
		operations = append(operations, deny)
	}
	if p.service.activation != nil {
		start, _ := approvalOperation(startAction)
		operations = append(operations, start)
	}
	if p.service.revocation {
		revoke, _ := approvalOperation(revokeAction)
		operations = append(operations, revoke)
	}
	if p.service.selfStop {
		stop, _ := approvalOperation(stopAction)
		operations = append(operations, stop)
	}
	return operations
}

func (p *approvalPhase) lifecycle() kernel.LifecyclePlan {
	if p.directStart() {
		return configurableStartLifecycle(0)
	}
	if p.binding.OperationID == approveAction && p.configurableGrant != nil {
		return configurableApprovalLifecycle(p.configurableGrant.requiredApprovals, p.configurableGrant.version)
	}
	if p.start != nil && p.configurableGrant != nil {
		return configurableStartLifecycle(p.configurableGrant.version)
	}
	if p.stop != nil {
		if p.service.quorumMode != singleApprovalStorage {
			return configurableStopLifecycle(p.stop.row.version)
		}
		return stopLifecycle
	}
	if p.deny != nil && p.configurableGrant != nil {
		return configurableDenialLifecycle(p.configurableGrant.version)
	}
	if p.revoke != nil {
		return revocationLifecycle(p.revoke.before)
	}
	return grantLifecycle(p.binding.OperationID)
}

func grantLifecycle(action string) kernel.LifecyclePlan {
	if action == requestAction {
		return kernel.LifecyclePlan{EventType: "impersonation.requested.v1", AfterVersion: 1}
	}
	if action == startAction {
		return kernel.LifecyclePlan{EventType: "impersonation.started.v1", BeforeVersion: 2, AfterVersion: 3}
	}
	if action == denyAction {
		return kernel.LifecyclePlan{EventType: "impersonation.denied.v1", BeforeVersion: 1, AfterVersion: 2}
	}
	return kernel.LifecyclePlan{EventType: "impersonation.approved.v1", BeforeVersion: 1, AfterVersion: 2}
}

func (s *Service) prepare(ctx context.Context, p *approvalPhase, network string) (PreparedCommand, error) {
	b := p.binding
	fields, err := sessionpg.OriginalSessionFields(p.actor.observed.Session)
	if err != nil {
		return PreparedCommand{}, identity.ForbiddenError{}
	}
	if p.revoke != nil {
		return s.prepareCommand(ctx, p, network, append(fields, p.revoke.fields(p.observed.digest)...))
	}
	if p.deny != nil {
		return s.prepareCommand(ctx, p, network, append(fields, p.deny.fields(p.observed.digest)...))
	}
	digest := p.original.request.Digest()
	fields = append(fields,
		identity.FeatureField{Name: "impersonation.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		identity.FeatureField{Name: "impersonation.target-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.target.Version}},
		identity.FeatureField{Name: "impersonation.requester-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.original.request.Actor().User())}},
		identity.FeatureField{Name: "impersonation.requester-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.original.requesterUserVersion}},
		identity.FeatureField{Name: "impersonation.requester-namespace", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.config.Session.Profile.PolicyNamespace}},
		identity.FeatureField{Name: "impersonation.requester-authority", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.original.requesterAuthorityVersion}},
	)
	if b.OperationID == approveAction {
		reason := p.reason.Digest()
		fields = append(fields,
			identity.FeatureField{Name: "impersonation.approval-reason", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: reason[:]}},
			identity.FeatureField{Name: "impersonation.grant-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.observed.version}},
			identity.FeatureField{Name: "impersonation.grant-expires", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: p.observed.expiresAt}},
		)
	}
	if b.OperationID == approveAction || b.OperationID == startAction && !p.directStart() {
		fields = append(fields, p.approver.commandFields()...)
	}
	if p.start != nil {
		fields = append(fields, p.start.commandFields()...)
		if p.configurableGrant != nil {
			set, err := kernel.ImpersonationApproverSetField(b, p.start.quorum.admissions())
			if err != nil {
				return PreparedCommand{}, err
			}
			fields = append(fields, set)
		}
	}
	return s.prepareCommand(ctx, p, network, fields)
}

func (s *Service) prepareCommand(ctx context.Context, p *approvalPhase, network string, fields []identity.FeatureField) (PreparedCommand, error) {
	b := p.binding
	op, ok := approvalOperation(b.OperationID)
	if !ok || b.ValidateFor(op) != nil {
		return PreparedCommand{}, impersonation.ErrInvalidInput
	}
	spec := identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields}
	var command identity.Command
	var err error
	if p.stop != nil {
		command, err = identity.NewFeatureCommand(spec)
	} else {
		command, err = identity.NewFeatureSessionCommand(spec, p.actor.input.Bearer)
	}
	if err != nil {
		return PreparedCommand{}, err
	}
	var at time.Time
	if err := s.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		if ctx.Err() != nil {
			return PreparedCommand{}, ctx.Err()
		}
		return PreparedCommand{}, identity.UnavailableError{}
	}
	at = at.UTC()
	if p.stop != nil {
		if !p.stop.unexpired(at) {
			return PreparedCommand{}, impersonation.ErrExpired
		}
	} else {
		if err := p.actor.requireFresh(at); err != nil {
			return PreparedCommand{}, err
		}
	}
	if b.OperationID == approveAction || b.OperationID == startAction && !p.directStart() || b.OperationID == denyAction {
		if !at.Before(p.observed.expiresAt) {
			return PreparedCommand{}, impersonation.ErrExpired
		}
	}
	command, counters, err := s.config.Risk.PrepareCommandCounters(command, risk.Subject{Actor: string(b.ActorID), Resource: b.RecordID, Network: network}, at)
	if err != nil {
		return PreparedCommand{}, err
	}
	p.command, p.counters = command, counters
	lifecycle := p.lifecycle()
	p.audit, err = grantAudit(b, op, lifecycle, at)
	if err != nil {
		return PreparedCommand{}, err
	}
	coordinator, registry, err := s.coordinator(p)
	if err != nil {
		return PreparedCommand{}, err
	}
	registration := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}
	plan, err := coordinator.PrepareCommandPlan(b, command, kernel.CommandPlan{
		Contributors: registry.Descriptors(), Feature: &registration, SubjectType: grantSubject,
		Lifecycle: &lifecycle, Audits: []kernel.AuditPlan{p.audit}, CommandCounters: &counters,
	})
	if err != nil {
		return PreparedCommand{}, err
	}
	return PreparedCommand{state: &preparedState{phase: p, owner: s, coordinator: coordinator, plan: plan}}, nil
}

func grantAudit(b identity.CommandBinding, op identity.FeatureOperation, transition kernel.LifecyclePlan, at time.Time) (kernel.AuditPlan, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: at, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: grantSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{
			"command.id": string(b.CommandID), "aggregate.type": grantSubject, "aggregate.id": b.RecordID,
			"aggregate.before_version": strconv.FormatUint(transition.BeforeVersion, 10),
			"aggregate.after_version":  strconv.FormatUint(transition.AfterVersion, 10), "retention.class": "protected",
		},
	})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, grantSubject, record)
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	return kernel.AuditPlan{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected",
		RetentionPolicyVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384}, nil
}

func (p *approvalPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	op, ok := approvalOperation(p.binding.OperationID)
	if !ok || command == (identity.Command{}) || command != p.command || plan.Feature == nil ||
		*plan.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}) ||
		plan.SubjectType != grantSubject || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() ||
		plan.CommandCounters == nil || *plan.CommandCounters != p.counters || len(plan.Audits) != 1 || plan.Audits[0] != p.audit ||
		plan.Capability != nil || plan.CapabilityIssuance != nil || plan.Delivery != nil || plan.OTP != nil || plan.RiskEvidence != nil ||
		plan.CaptchaEvidence != nil || plan.MFACompletion != nil || plan.MFAContinuation != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *approvalPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	var locked grantRecord
	b := p.binding
	if b.OperationID != requestAction && !p.directStart() {
		var err error
		if (p.stop != nil || p.revoke != nil) && p.service.quorumMode == directStartStorage {
			locked, err = lockDirectStartGrant(ctx, w, b)
		} else if p.configurableGrant != nil || p.stop != nil && p.service.quorumMode == configurableApprovalStorage {
			var selected configurableGrantRecord
			selected, err = lockConfigurableGrant(ctx, w, b.TenantID, impersonation.GrantID(b.RecordID))
			if err == nil && p.configurableGrant != nil && (selected.status != p.configurableGrant.status || selected.requiredApprovals != p.configurableGrant.requiredApprovals) {
				return identity.FeatureReceipt{}, identity.ConflictError{CommandID: b.CommandID}
			}
			locked = selected.grantRecord
		} else {
			locked, err = lockGrant(ctx, w, b.TenantID, impersonation.GrantID(b.RecordID))
		}
		if err != nil {
			return identity.FeatureReceipt{}, p.storageError(err)
		}
		if p.stop == nil && !sameGrant(locked, p.observed) {
			return identity.FeatureReceipt{}, identity.ConflictError{CommandID: b.CommandID}
		}
	}
	at, err := p.checkCurrent(ctx, w, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	id := impersonation.GrantID(b.RecordID)
	if b.OperationID == requestAction {
		grant, err := impersonation.NewPendingGrant(id, p.original.request, at)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		record := grantRecord{tenant: b.TenantID, id: id, requester: identity.UserID(b.ActorID), target: b.UserID,
			digest: p.original.request.Digest(), payload: p.payload, requestedAt: grant.RequestedAt(), expiresAt: grant.ExpiresAt(), version: grant.Version()}
		if p.service.quorumMode == configurableApprovalStorage {
			err = insertConfigurableGrant(ctx, w, configurableGrantRecord{grantRecord: record, requiredApprovals: p.original.request.Policy().RequiredApprovals(), status: grant.Status()})
		} else {
			err = insertPendingGrant(ctx, w, record)
		}
		if err != nil {
			return identity.FeatureReceipt{}, p.storageError(err)
		}
	} else if b.OperationID == approveAction {
		if p.configurableGrant != nil {
			selected := *p.configurableGrant
			selected.grantRecord = locked
			err := saveConfigurableApproval(ctx, w, selected, approvalRecord{commandID: b.CommandID, approver: identity.UserID(b.ActorID),
				payload: p.payload, decidedAt: at})
			if err != nil {
				return identity.FeatureReceipt{}, p.storageError(err)
			}
			op, _ := approvalOperation(b.OperationID)
			l := p.lifecycle()
			return identity.FeatureReceipt{Operation: op, BeforeVersion: l.BeforeVersion, AfterVersion: l.AfterVersion}, nil
		}
		grant, err := impersonation.NewPendingGrant(id, p.original.request, locked.requestedAt)
		if err != nil || !locked.expiresAt.Equal(grant.ExpiresAt()) {
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		reviewer, err := impersonation.NewActor(b.TenantID, identity.UserID(b.ActorID))
		if err != nil {
			return identity.FeatureReceipt{}, identity.ForbiddenError{}
		}
		_, decision, err := impersonation.Approve(grant, impersonation.ApprovalInput{GrantID: id, ExpectedVersion: locked.version,
			Request: p.original.request, Approver: reviewer, Reason: p.reason, At: at})
		if err != nil {
			return identity.FeatureReceipt{}, p.storageError(err)
		}
		err = saveApproval(ctx, w, locked, approvalRecord{commandID: b.CommandID, approver: identity.UserID(b.ActorID), payload: p.payload, decidedAt: decision.At()})
		if err != nil {
			return identity.FeatureReceipt{}, p.storageError(err)
		}
	} else if b.OperationID == denyAction {
		if err := p.applyDenial(ctx, w, locked, at); err != nil {
			return identity.FeatureReceipt{}, p.storageError(err)
		}
	} else if b.OperationID == startAction {
		if err := p.applyActivation(ctx, w, at); err != nil {
			return identity.FeatureReceipt{}, p.storageError(err)
		}
	} else if b.OperationID == revokeAction {
		if err := p.applyRevocation(ctx, w, locked, at); err != nil {
			return identity.FeatureReceipt{}, p.storageError(err)
		}
	} else if b.OperationID == stopAction {
		if err := p.storeStop(ctx, w, locked, at); err != nil {
			return identity.FeatureReceipt{}, err
		}
	} else {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	op, _ := approvalOperation(b.OperationID)
	l := p.lifecycle()
	return identity.FeatureReceipt{Operation: op, BeforeVersion: l.BeforeVersion, AfterVersion: l.AfterVersion}, nil
}

func sameGrant(a, b grantRecord) bool {
	return a.tenant == b.tenant && a.id == b.id && a.requester == b.requester && a.target == b.target && a.version == b.version &&
		a.digest == b.digest && a.requestedAt.Equal(b.requestedAt) && a.expiresAt.Equal(b.expiresAt) && bytes.Equal(a.payload, b.payload)
}

func (p *approvalPhase) storageError(err error) error {
	if errors.Is(err, impersonation.ErrConflict) || errors.Is(err, impersonation.ErrExpired) {
		return identity.ConflictError{CommandID: p.binding.CommandID}
	}
	return err
}

func (p *approvalPhase) checkCurrent(ctx context.Context, w kernel.Work, command identity.Command) (time.Time, error) {
	return p.checkInvocation(ctx, w, command, impersonation.StatusActive)
}

func (p *approvalPhase) checkInvocation(ctx context.Context, w kernel.Work, command identity.Command, stopStatus impersonation.Status) (time.Time, error) {
	b, registration, l, err := w.FeatureScope(p)
	op, _ := approvalOperation(p.binding.OperationID)
	if err != nil || b != p.binding || command != p.command || registration != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}) || l != p.lifecycle() {
		return time.Time{}, identity.ForbiddenError{}
	}
	if b.OperationID == stopAction {
		return p.checkStopWork(ctx, w, stopStatus)
	}
	// An inactive target cannot block authority reduction. Denial and revoke
	// still bind the original target and exact grant under its lock.
	if b.OperationID != revokeAction && b.OperationID != denyAction {
		if err := w.RequireActiveTargetUser(ctx, p, p.target); err != nil {
			return time.Time{}, err
		}
	}
	c := p.service.config
	if err := p.actor.checkWork(ctx, w, p, c.Session, c.CSRFKey, b); err != nil {
		return time.Time{}, err
	}
	if b.OperationID == approveAction || b.OperationID == startAction {
		requester := identity.User{ID: p.observed.requester, TenantID: b.TenantID, Status: identity.StatusActive, Version: p.original.requesterUserVersion}
		policy := kernel.UserAuthorizationAdmission{Scope: authority.AuthorityScope{
			TenantID: authorization.TenantID(b.TenantID), SubjectID: authorization.SubjectID(requester.ID), PolicyNamespace: c.Session.Profile.PolicyNamespace,
		}, Version: p.original.requesterAuthorityVersion}
		if err := w.RequireActiveImpersonationRequester(ctx, p, command, requester, policy); err != nil {
			return time.Time{}, err
		}
		if p.start != nil && p.configurableGrant != nil {
			if err := w.RequireActiveImpersonationApprovers(ctx, p, command, p.start.quorum.admissions()); err != nil {
				return time.Time{}, err
			}
		} else if !p.directStart() {
			if err := w.RequireActiveImpersonationApprover(ctx, p, command, p.approver.user, p.approver.admission()); err != nil {
				return time.Time{}, err
			}
		}
	}
	if b.OperationID == startAction && !p.directStart() {
		if err := p.checkRetainedActivationApproval(ctx, w); err != nil {
			return time.Time{}, err
		}
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return time.Time{}, err
	}
	at = at.UTC()
	if b.OperationID != requestAction && b.OperationID != revokeAction && !p.directStart() && !at.Before(p.observed.expiresAt) {
		return time.Time{}, identity.ConflictError{CommandID: b.CommandID}
	}
	// Resolve expiry against the latest in-transaction primary time after the
	// target, actor, original requester and native record locks are held.
	if err := p.actor.requireFresh(at); err != nil {
		return time.Time{}, err
	}
	return at, nil
}

func (p *approvalPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	at, err := p.checkInvocation(ctx, w, c, impersonation.StatusStopped)
	if err == nil && p.binding.OperationID == startAction {
		err = p.checkStoredActivationDeadline(ctx, w, at)
	}
	return err
}

func (p *approvalPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, registration, l, err := w.FeatureScope(p)
	op, selected := approvalOperation(b.OperationID)
	if err != nil || !selected || registration != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if b.OperationID == startAction && l == configurableStartLifecycle(0) && p.service.activation != nil {
		return recoverDirectStart(ctx, w, b)
	}
	if b.OperationID == stopAction && l == configurableStopLifecycle(1) && p.service.selfStop {
		return recoverStopEffect(ctx, w, b)
	}
	// A restart can select fixed-one writers on an already migrated database.
	// Nonlegacy frozen transitions still require their original quorum reader.
	// Exact legacy shapes keep working before v10 without reading new columns.
	configurable := p.service.quorumMode == configurableApprovalStorage || !matchesFixedRecoveryLifecycle(b.OperationID, l)
	required := 1
	if configurable && b.OperationID != requestAction {
		required, err = readConfigurableRecoveryQuorum(ctx, w, b)
		if err != nil {
			return kernel.RecoveryUnknown, err
		}
	}
	if b.OperationID == revokeAction {
		maxVersion := uint64(required) + 2
		if !p.service.revocation || l.BeforeVersion < 1 || l.BeforeVersion > maxVersion || l != revocationLifecycle(l.BeforeVersion) {
			return kernel.RecoveryUnknown, identity.ForbiddenError{}
		}
		if configurable {
			return recoverConfigurableRevocationEffect(ctx, w, b, l)
		}
		return recoverRevocationEffect(ctx, w, b, l)
	}
	if b.OperationID == stopAction {
		want := stopLifecycle
		if configurable {
			want = configurableStopLifecycle(uint64(required) + 2)
		}
		if !p.service.selfStop || l != want {
			return kernel.RecoveryUnknown, identity.ForbiddenError{}
		}
		return recoverStopEffect(ctx, w, b)
	}
	if b.OperationID == approveAction && configurable {
		return recoverConfigurableApproval(ctx, w, b, l, required)
	}
	if b.OperationID == startAction && configurable {
		if p.service.activation == nil || l != configurableStartLifecycle(uint64(required)+1) {
			return kernel.RecoveryUnknown, identity.ForbiddenError{}
		}
		return recoverActivationEffect(ctx, w, b)
	}
	if b.OperationID == denyAction && configurable {
		if !p.service.denial || l.BeforeVersion < 1 || l.BeforeVersion > uint64(required) ||
			l != configurableDenialLifecycle(l.BeforeVersion) {
			return kernel.RecoveryUnknown, identity.ForbiddenError{}
		}
		return recoverConfigurableDenialEffect(ctx, w, b, l.BeforeVersion)
	}
	if l != grantLifecycle(b.OperationID) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if b.OperationID == denyAction {
		if !p.service.denial {
			return kernel.RecoveryUnknown, identity.ForbiddenError{}
		}
		return recoverDenialEffect(ctx, w, b)
	}
	if b.OperationID == startAction && p.service.activation != nil {
		return recoverActivationEffect(ctx, w, b)
	}
	return recoverGrantEffect(ctx, w, b)
}

func matchesFixedRecoveryLifecycle(operation string, l kernel.LifecyclePlan) bool {
	switch operation {
	case revokeAction:
		return l.BeforeVersion >= 1 && l.BeforeVersion <= 3 && l == revocationLifecycle(l.BeforeVersion)
	case stopAction:
		return l == stopLifecycle
	default:
		return l == grantLifecycle(operation)
	}
}
