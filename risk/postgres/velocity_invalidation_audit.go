package postgres

import (
	"context"
	"encoding/base64"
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

// VelocityUnavailableAuditInput is trusted service attribution, never request
// data. IDs use the canonical 22-character internal form. PolicyVersion, tenant
// and epoch come only from the original native recovery owner. Retain the same
// CommandID and returned intent for every reconciliation; do not prepare again.
type VelocityUnavailableAuditInput struct {
	CommandID, CorrelationID identity.CommandID
	WorkerActorID            identity.SubjectID
	PolicyID                 string
}

// VelocityUnavailableAudit retains one original canonical immutable record and
// exact native activation. Copies may reconcile concurrently; the existing
// scoped primary lock serializes the transition. It owns no pool, transaction,
// journal or goroutine. Zero is invalid; serialization and logging are redacted.
type VelocityUnavailableAudit struct{ state *velocityUnavailableAudit }
type velocityUnavailableAudit struct {
	owner   *velocityRecovery
	healthy VelocityHealthy
	command identity.CommandID
	record  audit.Record
}

// EventID returns only the original canonical audit identity; zero returns empty.
// This metadata does not attest that either audit or invalidation committed.
func (i VelocityUnavailableAudit) EventID() string {
	if i.state == nil {
		return ""
	}
	return i.state.record.ID()
}

func (VelocityUnavailableAudit) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.VelocityUnavailableAudit(redacted)")
}
func (VelocityUnavailableAudit) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (VelocityUnavailableAudit) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// PrepareUnavailableAudit samples bounded primary UTC and builds the selected
// canonical event outside any transaction. It grants no current health or
// mutation authority; execution rechecks the exact original activation. The
// policy version is derived from the configured journal, not caller input.
// Retain the returned value: generating another event after an unknown commit
// cannot reconcile the original. No lifecycle event or native IO is performed.
func (r VelocityRecovery) PrepareUnavailableAudit(ctx context.Context, healthy VelocityHealthy, i VelocityUnavailableAuditInput) (VelocityUnavailableAudit, error) {
	invalid := identity.InvalidInputError{Field: "velocity_invalidation_audit"}
	if ctx == nil {
		return VelocityUnavailableAudit{}, invalid
	}
	if err := ctx.Err(); err != nil {
		return VelocityUnavailableAudit{}, err
	}
	if r.state == nil || healthy.state == nil || healthy.state.owner != r.state || healthy.state.activated.IsZero() {
		return VelocityUnavailableAudit{}, invalid
	}
	for _, id := range []string{string(i.CommandID), string(i.CorrelationID), string(i.WorkerActorID), i.PolicyID, healthy.state.lease.tenant} {
		if _, err := identity.ParseCommandID(id); err != nil {
			return VelocityUnavailableAudit{}, invalid
		}
	}
	bounded, cancel, err := r.state.bounded(ctx)
	if err != nil {
		return VelocityUnavailableAudit{}, err
	}
	defer cancel()
	var occurred time.Time
	if err := r.state.journal.pool.Raw().QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&occurred); err != nil {
		return VelocityUnavailableAudit{}, velocityPublicationError(bounded, err)
	}
	admission, err := r.state.journal.policy.Admit("identity.password.signin")
	if err != nil {
		return VelocityUnavailableAudit{}, invalid
	}
	builder, err := identity.NewIdentitySecurityEventV1(clock.System{})
	if err != nil {
		return VelocityUnavailableAudit{}, err
	}
	record, err := builder.BuildRiskValkeyUnavailable(bounded, identity.RiskValkeyUnavailableEventInput{
		OccurredAt: occurred.UTC(), TenantID: identity.TenantID(healthy.state.lease.tenant), EpochID: identity.SubjectID(base64.RawURLEncoding.EncodeToString(healthy.state.lease.epoch[:])),
		CommandID: i.CommandID, CorrelationID: i.CorrelationID, WorkerActorID: i.WorkerActorID, PolicyID: i.PolicyID, PolicyVersion: admission.PolicyVersion,
	})
	if err != nil {
		return VelocityUnavailableAudit{}, err
	}
	return VelocityUnavailableAudit{state: &velocityUnavailableAudit{owner: r.state, healthy: healthy, command: i.CommandID, record: record}}, nil
}

// InvalidateHealthyAudited stages the exact retained event through the existing
// audit TxWriter in InvalidateHealthy's sole native transaction. A stage failure
// aborts invalidation. An already-unavailable epoch accepts only the byte-identical
// existing record; a newly prepared event rolls back rather than inventing a
// second transition. Original generation, counters, lockouts and expiry remain.
// A commit acknowledgement error is UnknownCommitError bound to the original
// command, never permission to reprepare. Reconcile only this same value. Default
// InvalidateHealthy remains unchanged and emits no audit or lifecycle event.
func (r VelocityRecovery) InvalidateHealthyAudited(ctx context.Context, i VelocityUnavailableAudit) error {
	if i.state == nil || r.state == nil || i.state.owner != r.state {
		return identity.InvalidInputError{Field: "velocity_invalidation_audit"}
	}
	return r.invalidateHealthy(ctx, i.state.healthy, i.state, nil)
}

func stageVelocityUnavailableAudit(ctx context.Context, tx pgx.Tx, original *velocityUnavailableAudit, wasHealthy bool) error {
	writer, err := auditpg.NewTx(tx, auditpg.Config{MaxBatchRecords: 1, MaxBatchBytes: 16384})
	if err != nil {
		return identity.UnavailableError{}
	}
	result, err := writer.Stage(ctx, []audit.Record{original.record})
	if err != nil {
		return errors.Join(identity.UnavailableError{}, err)
	}
	if len(result.Results) != 1 || result.Results[0].RecordID != original.record.ID() {
		return identity.UnavailableError{}
	}
	status := result.Results[0].Status
	if wasHealthy && status == audit.AppendAccepted || !wasHealthy && status == audit.AppendDuplicate {
		return nil
	}
	return identity.ConflictError{CommandID: original.command}
}

func velocityUnavailableCommitError(ctx context.Context, command identity.CommandID) error {
	return errors.Join(identity.UnknownCommitError{CommandID: command}, ctx.Err())
}
