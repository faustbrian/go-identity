package postgres

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/jackc/pgx/v5"
)

// VelocityExhaustionAuditInput is trusted service attribution, never request
// data. The existing native receipt supplies the original canonical attempt/
// command, tenant and policy version; callers cannot substitute a subject ID.
type VelocityExhaustionAuditInput struct {
	CorrelationID identity.CommandID
	WorkerActorID identity.SubjectID
	PolicyID      string
}

// VelocityExhaustionAudit retains one original native attempt/result and
// immutable canonical record. Zero is invalid; copies may reconcile under the
// existing native scope/attempt locks. It owns no pool, transaction, journal or
// goroutine. Formatting is redacted and serialization is rejected.
type VelocityExhaustionAudit struct{ state *velocityExhaustionAudit }
type velocityExhaustionAudit struct {
	owner   *velocityJournal
	attempt VelocityAttempt
	result  risk.CounterResult
	command identity.CommandID
	record  audit.Record
}

// EventID returns original event identity metadata, not proof of commit.
func (i VelocityExhaustionAudit) EventID() string {
	if i.state == nil {
		return ""
	}
	return i.state.record.ID()
}
func (VelocityExhaustionAudit) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.VelocityExhaustionAudit(redacted)")
}
func (VelocityExhaustionAudit) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (VelocityExhaustionAudit) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// PrepareExhaustionAudit prepares one immutable record for a complete committed
// declaration strictly exceeding its original bound limit. N permits N attempts
// (risk.CounterCoordinator.Mutate); equality is not exhaustion. The genuine
// native receipt must use an original canonical service-generated attempt ID.
// Bounded primary UTC supplies declaration time outside any transaction. This
// grants no result/dispatch authority; execution rechecks authenticated history.
func (j VelocityJournal) PrepareExhaustionAudit(ctx context.Context, a VelocityAttempt, result risk.CounterResult, i VelocityExhaustionAuditInput) (VelocityExhaustionAudit, error) {
	invalid := identity.InvalidInputError{Field: "velocity_exhaustion_audit"}
	if ctx == nil {
		return VelocityExhaustionAudit{}, invalid
	}
	if err := ctx.Err(); err != nil {
		return VelocityExhaustionAudit{}, err
	}
	if _, _, err := j.exhaustedDeclaration(a, result); err != nil {
		return VelocityExhaustionAudit{}, err
	}
	for _, id := range []string{string(i.CorrelationID), string(i.WorkerActorID), i.PolicyID} {
		if _, err := identity.ParseCommandID(id); err != nil {
			return VelocityExhaustionAudit{}, invalid
		}
	}
	bounded, cancel := context.WithTimeout(ctx, j.state.timeout)
	defer cancel()
	var occurred time.Time
	if err := j.state.pool.Raw().QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&occurred); err != nil {
		return VelocityExhaustionAudit{}, velocityPublicationError(bounded, err)
	}
	binding := a.state.command.Bindings()
	builder, err := identity.NewIdentitySecurityEventV1(clock.System{})
	if err != nil {
		return VelocityExhaustionAudit{}, err
	}
	command := identity.CommandID(binding.Attempt)
	record, err := builder.BuildRiskValkeyExhaustion(bounded, identity.RiskValkeyExhaustionEventInput{
		OccurredAt: occurred.UTC(), TenantID: identity.TenantID(binding.Tenant), AttemptID: identity.SubjectID(binding.Attempt), CommandID: command,
		CorrelationID: i.CorrelationID, WorkerActorID: i.WorkerActorID, PolicyID: i.PolicyID, PolicyVersion: binding.PolicyVersion,
	})
	if err != nil {
		return VelocityExhaustionAudit{}, err
	}
	return VelocityExhaustionAudit{state: &velocityExhaustionAudit{owner: j.state, attempt: a, result: result, command: command, record: record}}, nil
}

func (j VelocityJournal) exhaustedDeclaration(a VelocityAttempt, result risk.CounterResult) (risk.CounterOutcome, []risk.Counter, error) {
	if j.state == nil || a.state == nil || a.state.owner != j.state || a.state.sequence <= 0 || a.state.command.ValidateConfiguration(j.state.policy, j.state.keys) != nil {
		return 0, nil, risk.ErrInvalidCounterCommand
	}
	binding := a.state.command.Bindings()
	for _, id := range []string{binding.Tenant, binding.Attempt} {
		if _, err := identity.ParseCommandID(id); err != nil {
			return 0, nil, risk.ErrInvalidCounterCommand
		}
	}
	outcome, snapshot, err := result.Declaration(a.state.command)
	if err != nil || outcome != risk.CounterCommitted || !velocitySnapshotsValid(binding, snapshot) {
		return 0, nil, risk.ErrInvalidCounterResult
	}
	for _, counter := range snapshot {
		if counter.Value > binding.Limit {
			return outcome, snapshot, nil
		}
	}
	return 0, nil, risk.ErrInvalidCounterResult
}

// RecordExhaustionAudited stages the original event in RecordResult's sole
// native terminal-declaration transaction. New terminal state requires a new
// accepted record; existing exact state requires the byte-identical duplicate.
// Audit or native failure rolls back both. UnknownCommitError retains the
// original native command; reconcile this same intent, not another event.
// Ordinary RecordResult is unchanged. This records declared historical
// exhaustion, not native Valkey truth, current signal validity or a lifecycle.
func (j VelocityJournal) RecordExhaustionAudited(ctx context.Context, i VelocityExhaustionAudit) error {
	if ctx == nil || j.state == nil || i.state == nil || i.state.owner != j.state {
		return identity.InvalidInputError{Field: "velocity_exhaustion_audit"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s := i.state
	outcome, snapshot, err := j.exhaustedDeclaration(s.attempt, s.result)
	if err != nil {
		return err
	}
	if err := j.recordResult(ctx, s.attempt, outcome, snapshot, s); err != nil {
		return errors.Join(err, ctx.Err())
	}
	return nil
}

func stageVelocityExhaustionAudit(ctx context.Context, tx pgx.Tx, original *velocityExhaustionAudit, first bool) error {
	writer, err := auditpg.NewTx(tx, auditpg.Config{MaxBatchRecords: 1, MaxBatchBytes: 16384})
	if err != nil {
		return identity.UnavailableError{}
	}
	result, err := writer.Stage(ctx, []audit.Record{original.record})
	if err != nil || len(result.Results) != 1 || result.Results[0].RecordID != original.record.ID() {
		return identity.UnavailableError{}
	}
	status := result.Results[0].Status
	if first && status == audit.AppendAccepted || !first && status == audit.AppendDuplicate {
		return nil
	}
	return identity.ConflictError{CommandID: original.command}
}
func velocityExhaustionCommitError(ctx context.Context, command identity.CommandID) error {
	return errors.Join(identity.UnknownCommitError{CommandID: command}, ctx.Err())
}
