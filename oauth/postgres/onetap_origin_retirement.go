package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// OneTapOriginRetirementRequest identifies one original flow and committed
// provider-disable cascade. This is operator correlation, never browser input
// or source authority. Recover an uncertain result with the exact same request;
// the original coordinator journal is the sole per-item checkpoint.
type OneTapOriginRetirementRequest struct {
	CommandID, OriginCommandID, SourceCommandID identity.CommandID
	FlowID                                      identity.PreAuthTransactionID
	CascadeID                                   identity.CascadeID
	// OriginUserID is the initiating user of a signed-in link flow, as
	// ListDisabledProviderOrigins reports it. It is required on a link start
	// owner and must be empty otherwise.
	OriginUserID identity.UserID
}

// RetireDisabledProviderOrigin consumes one original pending/reserved neutral
// One Tap flow, terminalizes its exact callback capability and erases sealed
// proof custody in one coordinator transaction. It selects only this service's
// original registered epoch and a real immutable disable-cascade admission.
// The trusted operator must belong to that same primary authority. No callback
// credential, provider request, session or whole-consumer acknowledgement is
// produced. Expiry never extends and does not strand source-authorized cleanup.
//
// This borrows existing dependencies and respects their bounded contexts.
// Missing or foreign originals deny without partial effects; an already
// terminal original settles as OneTapOriginRetirementSettled. An exact
// committed retry returns the original receipt without reopening erased custody.
func (s *OneTapStartService) RetireDisabledProviderOrigin(ctx context.Context, operator *ProviderAuthorityOperator, r OneTapOriginRetirementRequest) (identity.CommandResult, error) {
	if ctx == nil || s == nil || s.config == nil || s.pool == nil || s.pool.Raw() == nil || s.directory == nil || s.envelopes == nil ||
		s.credentialProfile != oneTapSignedAssertion || operator == nil {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	c := s.config()
	if c.ProviderAuthority == nil || c.ProviderAuthority.original == nil {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	selected := c.ProviderAuthority.original()
	if operator.authority != selected.authority || operator.authority == nil || operator.authority.pool.Raw() != s.pool.Raw() {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	admission, err := s.oneTapRetirementAdmission(ctx, operator.authority.pool.Raw().QueryRow(ctx,
		providerDisableCascadeReadSQL(operator.authority.cascadeTable), string(c.TenantID), string(r.SourceCommandID)), operator, r)
	if err != nil {
		return identity.CommandResult{}, err
	}
	op := kernel.OneTapOriginRetirementOperation()
	binding := identity.CommandBinding{CommandID: r.CommandID, TenantID: c.TenantID, ActorID: c.Issuance.ActorID,
		ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: string(r.FlowID), RecordID: string(r.FlowID), CorrelationID: string(r.OriginCommandID),
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: c.Issuance.PolicyID, PolicyVersion: c.Issuance.PolicyVersion}
	if (s.link != nil) != (r.OriginUserID != "") {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	var command identity.Command
	if s.link != nil {
		command, err = kernel.NewOneTapLinkOriginRetirementCommand(binding, oneTapRetirementSource(admission), r.OriginUserID)
	} else {
		command, err = kernel.NewOneTapOriginRetirementCommand(binding, oneTapRetirementSource(admission))
	}
	if err != nil {
		return identity.CommandResult{}, err
	}
	p := &oneTapRetirementPhase{service: s, operator: operator, request: r, admission: admission, command: command}
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return identity.CommandResult{}, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return identity.CommandResult{}, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.directory, auditing, lifecycle, p})
	if err != nil {
		return identity.CommandResult{}, err
	}
	coordinator, err := kernel.NewCoordinator(s.pool, registry, c.Coordinator)
	if err != nil {
		return identity.CommandResult{}, err
	}
	audits, err := oneTapRetirementAudit(binding, c.AuditRetentionPolicyVersion)
	if err != nil {
		return identity.CommandResult{}, err
	}
	feature := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}
	effect := kernel.OneTapOriginRetirementLifecycle()
	plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &feature,
		SubjectType: "onetap_origin_retirement", Audits: []kernel.AuditPlan{audits}, Lifecycle: &effect})
	if err != nil {
		return identity.CommandResult{}, err
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return result, err
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	//glippy:ignore discarded-error -- safety net for early returns; after Commit it only reports closed Work.
	defer coordinator.Abort(work, identity.UnavailableError{})
	applied, err := coordinator.ApplyFeature(ctx, work, command)
	if err != nil {
		return coordinator.Abort(work, err)
	}
	return coordinator.Commit(work, applied)
}

// OneTapOriginRetirementSettled reports whether RetireDisabledProviderOrigin
// found the exact original already consumed or released. That journaled
// NotCommitted outcome is done for the provider-disable cascade: nothing was
// changed and an exact retry returns it again. It is not a retirement receipt.
func OneTapOriginRetirementSettled(r identity.CommandResult, err error) bool {
	var detail kernel.TypedFeatureFailureError
	return r.Outcome == identity.CommitOutcomeNotCommitted && r.Feature != nil && r.Feature.Operation == kernel.OneTapOriginRetirementOperation() &&
		errors.As(err, &detail) && detail.Code == kernel.FeatureFailureOneTapOriginAlreadySettled
}

type oneTapRetirementPhase struct {
	service   *OneTapStartService
	operator  *ProviderAuthorityOperator
	request   OneTapOriginRetirementRequest
	admission ProviderDisableAdmission
	command   identity.Command
}

func (*oneTapRetirementPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.OneTapOriginRetirementDescriptor()
}
func (*oneTapRetirementPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.OneTapOriginRetirementOperation()}
}

func (p *oneTapRetirementPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command != p.command || command == (identity.Command{}) || plan.Feature == nil ||
		*plan.Feature != (kernel.FeatureRegistration{Operation: kernel.OneTapOriginRetirementOperation(), Contributor: p.Descriptor()}) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *oneTapRetirementPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	scope, err := w.OneTapOriginRetirementScope(ctx, p, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if scope.Source != oneTapRetirementSource(p.admission) {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := p.requireOneTapRetirementAdmission(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	// A callback or another retirement already made the original terminal.
	// Journal the no-change outcome so the cascade can count it as done.
	settled, err := sessionpg.OneTapOriginPreAuthSettled(ctx, w, p, command, p.service.config().Session)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if settled {
		return identity.FeatureReceipt{}, w.MarkOneTapOriginAlreadySettled(ctx, p, command)
	}
	grant, err := w.OneTapOriginRetirementGrant(ctx, p, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	original, record, mutation, err := p.authenticateOneTapRetirementCustody(ctx, w, scope, grant)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	// The capability owner locks before session/ciphertext mutation, as on
	// ordinary completion. Every later failure rolls back that terminalization.
	if err := capabilitypg.RetireOneTapOriginGrant(ctx, w, p, command, grant); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := sessionpg.RetireAssertionOneTapPreAuth(ctx, w, p, command, p.service.config().Session, original, record, p.service.selected); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := capabilitypg.ConfirmOneTapOriginGrantTerminal(ctx, w, p, command, grant); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := mutation.erase(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: kernel.OneTapOriginRetirementOperation(), AfterVersion: 1}, nil
}

func (*oneTapRetirementPhase) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil // The original local command journal owns settlement.
}

func oneTapRetirementAudit(b identity.CommandBinding, retention uint64) (kernel.AuditPlan, error) {
	const action, subject = "identity.oauth.onetap_origin.retire", "onetap_origin_retirement"
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: action, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: subject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject, "aggregate.id": b.RecordID,
			"aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, kernel.OneTapOriginRetirementOperation(), subject, record)
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	return kernel.AuditPlan{EventType: action, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected",
		RetentionPolicyVersion: retention, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384}, nil
}
