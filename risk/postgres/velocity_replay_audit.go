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

// VelocityReplayAuditInput is trusted service attribution, never request
// data. IDs use the canonical internal form. The native owner derives tenant,
// epoch and policy version. Retain the original command and returned intent for
// all reconciliation; do not prepare a replacement after ambiguous commit.
// Select a distinct service command for each original terminal replay effect.
type VelocityReplayAuditInput struct {
	CommandID, CorrelationID identity.CommandID
	WorkerActorID            identity.SubjectID
	PolicyID                 string
}

// VelocityReplayAudit retains the exact original terminal recovery effect custody
// and immutable canonical record. Copies may reconcile concurrently under the
// existing primary scope lock. Zero is invalid; formatting/serialization are
// redacted. It owns no pool, transaction, journal or goroutine.
type VelocityReplayAudit struct{ state *velocityReplayAudit }
type velocityReplayAudit struct {
	owner   *velocityRecovery
	lease   VelocityRecoveryLease
	owned   risk.VelocityLease
	ack     risk.VelocityAcknowledgement
	command identity.CommandID
	record  audit.Record
}

// EventID returns the original audit identity, not proof of commit. Zero is empty.
func (i VelocityReplayAudit) EventID() string {
	if i.state == nil {
		return ""
	}
	return i.state.record.ID()
}

func (VelocityReplayAudit) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.VelocityReplayAudit(redacted)")
}
func (VelocityReplayAudit) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (VelocityReplayAudit) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// PrepareReplayAudit samples bounded primary UTC and prepares one canonical
// record outside any transaction. It grants no confirmation or health authority.
// Execution reauthenticates native acknowledgement, original history and current primary
// lease. Retain the returned value: a new event cannot reconcile an old commit.
func (r VelocityRecovery) PrepareReplayAudit(ctx context.Context, lease VelocityRecoveryLease, owned risk.VelocityLease, ack risk.VelocityAcknowledgement, i VelocityReplayAuditInput) (VelocityReplayAudit, error) {
	invalid := identity.InvalidInputError{Field: "velocity_replay_audit"}
	if ctx == nil {
		return VelocityReplayAudit{}, invalid
	}
	if err := ctx.Err(); err != nil {
		return VelocityReplayAudit{}, err
	}
	if r.state == nil || r.state.journalIssuer == (risk.VelocityJournalIssuer{}) || lease.state == nil || lease.state.owner != r.state || owned == (risk.VelocityLease{}) || ack == (risk.VelocityAcknowledgement{}) {
		return VelocityReplayAudit{}, invalid
	}
	for _, id := range []string{string(i.CommandID), string(i.CorrelationID), string(i.WorkerActorID), i.PolicyID, lease.state.tenant} {
		if _, err := identity.ParseCommandID(id); err != nil {
			return VelocityReplayAudit{}, invalid
		}
	}
	bounded, cancel, err := r.state.bounded(ctx)
	if err != nil {
		return VelocityReplayAudit{}, err
	}
	defer cancel()
	var occurred time.Time
	if err := r.state.journal.pool.Raw().QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&occurred); err != nil {
		return VelocityReplayAudit{}, velocityPublicationError(bounded, err)
	}
	admission, err := r.state.journal.policy.Admit("identity.password.signin")
	if err != nil {
		return VelocityReplayAudit{}, invalid
	}
	builder, err := identity.NewIdentitySecurityEventV1(clock.System{})
	if err != nil {
		return VelocityReplayAudit{}, err
	}
	record, err := builder.BuildRiskValkeyReplay(bounded, identity.RiskValkeyReplayEventInput{
		OccurredAt: occurred.UTC(), TenantID: identity.TenantID(lease.state.tenant), EpochID: identity.SubjectID(base64.RawURLEncoding.EncodeToString(lease.state.epoch[:])),
		CommandID: i.CommandID, CorrelationID: i.CorrelationID, WorkerActorID: i.WorkerActorID, PolicyID: i.PolicyID, PolicyVersion: admission.PolicyVersion,
	})
	if err != nil {
		return VelocityReplayAudit{}, err
	}
	return VelocityReplayAudit{state: &velocityReplayAudit{owner: r.state, lease: lease, owned: owned, ack: ack, command: i.CommandID, record: record}}, nil
}

// RecordAppliedAudited stages the retained canonical record in the existing
// sole primary applied-progress transaction. Audit failure rolls back
// applied progress. An already-applied effect accepts only the byte-identical
// stored record, never a fresh event. Commit acknowledgement ambiguity returns
// UnknownCommitError bound to the original command; reconcile this same intent.
// Default RecordApplied remains unaudited. This operation never activates
// healthy admission, performs native IO under SQL locks or emits lifecycle data.
func (r VelocityRecovery) RecordAppliedAudited(ctx context.Context, i VelocityReplayAudit) error {
	if r.state == nil || i.state == nil || i.state.owner != r.state {
		return identity.InvalidInputError{Field: "velocity_replay_audit"}
	}
	s := i.state
	if ctx == nil {
		return identity.InvalidInputError{Field: "velocity_replay_audit"}
	}
	err := r.recordApplied(ctx, s.lease, s.owned, s.ack, s)
	if err != nil {
		return errors.Join(err, ctx.Err())
	}
	return nil
}

func stageVelocityReplayAudit(ctx context.Context, tx pgx.Tx, original *velocityReplayAudit, first bool) error {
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
