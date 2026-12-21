package postgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// StatusImpersonationContributor is the selected native fixed-one grant owner.
// Apply must irreversibly terminate all grants involving the source user and
// fence retained approval/start intent in this Work, or return an error. It
// must not open transactions, invoke external effects, or authenticate an
// administrator. Kernel invokes it only for original suspend/ban execution.
// Recovery reads only this participant's original retained evidence.
type StatusImpersonationContributor interface {
	RecoveryContributor
	ApplyStatusImpersonation(context.Context, Work) error
}

// StatusImpersonationContract is the fixed-one event-authorized revocation
// contract to freeze in the original identity/impersonation consumer row.
// Selecting its fingerprint alone never claims cleanup has run.
func StatusImpersonationContract() StatusConsumerContract {
	return StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("identity/impersonation:status:fixed-one:original-work:v1"))}
}

func statusImpersonationDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/impersonation", ContractID: "identity.impersonation.status", Version: 1}
}

func statusImpersonationPlanSelected(binding identity.CommandBinding, plan CommandPlan) bool {
	if !statusOperation(binding.OperationID) || binding.SchemaID != "identity-lifecycle" || binding.SchemaVersion != 1 ||
		plan.Capability != nil || plan.Lifecycle == nil || plan.Lifecycle.EventType != kernelLifecycleEvent(binding.OperationID) ||
		plan.Lifecycle.BeforeVersion == 0 || plan.Lifecycle.BeforeVersion == ^uint64(0) || plan.Lifecycle.AfterVersion != plan.Lifecycle.BeforeVersion+1 {
		return false
	}
	for _, descriptor := range plan.Contributors {
		if descriptor == statusImpersonationDescriptor() {
			return true
		}
	}
	return false
}

// StatusImpersonationScope is the exact original transition, not administrator
// authority or a reusable event credential. Obtain it only through the Work
// method during this contributor's invocation. The original source user lock,
// frozen consumer contract, cascade and event are already held by that Work.
type StatusImpersonationScope struct {
	TenantID         identity.TenantID
	UserID           identity.UserID
	CommandID        identity.CommandID
	CascadeID        identity.CascadeID
	Generation       uint64
	AggregateVersion uint64
	AuthorityVersion uint64
	EventID          string
	OccurredAt       time.Time
}

func (StatusImpersonationScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.StatusImpersonationScope(redacted)"))
}

type statusImpersonationInvocation struct {
	participant StatusImpersonationContributor
	scope       StatusImpersonationScope
}

func selectStatusImpersonation(o *CreationUnitOfWork) error {
	p := o.status.config.Impersonation
	if p == nil {
		return nil
	}
	if nilContributor(p) || !sameParticipant(p, p) || o.status.config.ConsumerContracts["identity/impersonation"] != StatusImpersonationContract() {
		return identity.InvalidInputError{Field: "status_impersonation"}
	}
	for _, entry := range o.coordinator.registry.state.entries {
		if sameParticipant(entry.contributor, p) && entry.descriptor == statusImpersonationDescriptor() {
			o.contributors = append(o.contributors, entry.descriptor)
			return nil
		}
	}
	return identity.InvalidInputError{Field: "status_impersonation"}
}

// StatusImpersonationScope grants only the exact registered participant access
// to this original source during ApplyStatusImpersonation. Ordinary feature
// Work, a foreign instance, another operation, expired/retained Work and zero
// values cannot acquire this scope. SQL remains subject to Work poisoning.
func (w Work) StatusImpersonationScope(ctx context.Context, p StatusImpersonationContributor) (StatusImpersonationScope, error) {
	var zero StatusImpersonationScope
	if ctx == nil || ctx.Err() != nil || w.usable() != nil || nilContributor(p) || w.state.statusImpersonation == nil ||
		!sameParticipant(w.state.statusImpersonation.participant, p) || w.state.status == nil || w.state.status.Revocation == nil ||
		w.state.binding.OperationID != "identity.user.suspend" && w.state.binding.OperationID != "identity.admin.user-ban" {
		return zero, identity.ForbiddenError{}
	}
	s := w.state.statusImpersonation.scope
	r := w.state.status
	if s.TenantID != w.state.binding.TenantID || s.UserID != w.state.binding.UserID || s.CommandID != w.state.binding.CommandID ||
		s.CascadeID != r.Revocation.CascadeID || s.Generation != r.Revocation.Generation || s.AuthorityVersion != r.Revocation.AuthorityVersion ||
		s.AggregateVersion != r.User.Version || s.EventID != lifecycleEventID(s.CommandID, 0) {
		return zero, identity.ForbiddenError{}
	}
	return s, nil
}

func (o *CreationUnitOfWork) applyStatusImpersonation(ctx context.Context, w Work, spec identity.UserStatusCommand, cascade identity.CascadeID, event string, at time.Time) error {
	p := o.status.config.Impersonation
	if p == nil || spec.TargetStatus == identity.StatusActive {
		return nil
	}
	scope := StatusImpersonationScope{
		TenantID: spec.Binding.TenantID, UserID: spec.Binding.UserID, CommandID: spec.Binding.CommandID,
		CascadeID: cascade, Generation: 1, AggregateVersion: spec.ExpectedVersion + 1,
		AuthorityVersion: spec.ExpectedAuthorityVersion + 1, EventID: event, OccurredAt: at,
	}
	w.state.statusImpersonation = &statusImpersonationInvocation{participant: p, scope: scope}
	defer func() { w.state.statusImpersonation = nil }()
	if err := p.ApplyStatusImpersonation(ctx, w); err != nil {
		return err
	}
	// Native effects and acknowledgement are one original Work transaction.
	// The public admission receipt remains pending for the full frozen union.
	count, err := w.Exec(ctx, `INSERT INTO identity.status_impersonation_checkpoints
 (tenant_id,cascade_id,consumer_id,command_id,event_id,aggregate_version,authority_version,applied_at)
 SELECT c.tenant_id,c.cascade_id,m.consumer_id,c.command_id,c.trigger_event_id,c.aggregate_version,c.authority_version,$4
 FROM identity.status_cascades c JOIN identity.status_consumers m USING(tenant_id,cascade_id)
 WHERE c.tenant_id=$1 AND c.cascade_id=$2 AND c.command_id=$3
 AND c.operation IN ('identity.user.suspend','identity.admin.user-ban') AND c.generation=1
 AND c.trigger_event_type='identity.suspended.v1' AND c.trigger_schema_version=1
 AND m.consumer_id='identity/impersonation' AND m.state='pending'`,
		string(scope.TenantID), string(cascade), string(scope.CommandID), at)
	if err != nil {
		return err
	}
	if count != 1 {
		return identity.ConflictError{}
	}
	return nil
}
