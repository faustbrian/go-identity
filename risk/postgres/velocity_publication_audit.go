package postgres

import (
	"context"
	"encoding/base64"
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

// VelocityPublicationAuditInput is trusted service attribution, never request
// data. IDs use the canonical internal form. The native owner derives tenant,
// epoch and policy version. Retain the original command and returned intent for
// all reconciliation; do not prepare a replacement after ambiguous commit.
type VelocityPublicationAuditInput struct {
	CommandID, CorrelationID identity.CommandID
	WorkerActorID            identity.SubjectID
	PolicyID                 string
}

// VelocityPublicationAudit retains the exact original native publication custody
// and immutable canonical record. Copies may reconcile concurrently under the
// existing primary scope lock. Zero is invalid; formatting/serialization are
// redacted. It owns no pool, transaction, journal or goroutine.
type VelocityPublicationAudit struct{ state *velocityPublicationAudit }
type velocityPublicationAudit struct {
	owner       *velocityRecovery
	lease       VelocityRecoveryLease
	owned       risk.VelocityLease
	cut         VelocityRecoveryClosure
	exported    risk.VelocityClosure
	publication risk.VelocityPublication
	command     identity.CommandID
	record      audit.Record
}

// EventID returns the original audit identity, not proof of commit. Zero is empty.
func (i VelocityPublicationAudit) EventID() string {
	if i.state == nil {
		return ""
	}
	return i.state.record.ID()
}

func (VelocityPublicationAudit) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.VelocityPublicationAudit(redacted)")
}
func (VelocityPublicationAudit) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (VelocityPublicationAudit) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// PreparePublicationAudit samples bounded primary UTC and prepares one canonical
// record outside any transaction. It grants no confirmation or health authority.
// Execution reauthenticates native custody, original cut and current primary
// lease. Retain the returned value: a new event cannot reconcile an old commit.
func (r VelocityRecovery) PreparePublicationAudit(ctx context.Context, lease VelocityRecoveryLease, owned risk.VelocityLease, cut VelocityRecoveryClosure, exported risk.VelocityClosure, publication risk.VelocityPublication, i VelocityPublicationAuditInput) (VelocityPublicationAudit, error) {
	invalid := identity.InvalidInputError{Field: "velocity_publication_audit"}
	if ctx == nil {
		return VelocityPublicationAudit{}, invalid
	}
	if err := ctx.Err(); err != nil {
		return VelocityPublicationAudit{}, err
	}
	if r.state == nil || r.state.journalIssuer == (risk.VelocityJournalIssuer{}) || lease.state == nil || lease.state.owner != r.state || cut.state == nil || cut.state.lease != lease.state || cut.state.started.IsZero() || owned == (risk.VelocityLease{}) || exported == (risk.VelocityClosure{}) || publication == (risk.VelocityPublication{}) {
		return VelocityPublicationAudit{}, invalid
	}
	for _, id := range []string{string(i.CommandID), string(i.CorrelationID), string(i.WorkerActorID), i.PolicyID, lease.state.tenant} {
		if _, err := identity.ParseCommandID(id); err != nil {
			return VelocityPublicationAudit{}, invalid
		}
	}
	bounded, cancel, err := r.state.bounded(ctx)
	if err != nil {
		return VelocityPublicationAudit{}, err
	}
	defer cancel()
	var occurred time.Time
	if err := r.state.journal.pool.Raw().QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&occurred); err != nil {
		return VelocityPublicationAudit{}, velocityPublicationError(bounded, err)
	}
	admission, err := r.state.journal.policy.Admit("identity.password.signin")
	if err != nil {
		return VelocityPublicationAudit{}, invalid
	}
	builder, err := identity.NewIdentitySecurityEventV1(clock.System{})
	if err != nil {
		return VelocityPublicationAudit{}, err
	}
	record, err := builder.BuildRiskValkeyPublication(bounded, identity.RiskValkeyPublicationEventInput{
		OccurredAt: occurred.UTC(), TenantID: identity.TenantID(lease.state.tenant), EpochID: identity.SubjectID(base64.RawURLEncoding.EncodeToString(lease.state.epoch[:])),
		CommandID: i.CommandID, CorrelationID: i.CorrelationID, WorkerActorID: i.WorkerActorID, PolicyID: i.PolicyID, PolicyVersion: admission.PolicyVersion,
	})
	if err != nil {
		return VelocityPublicationAudit{}, err
	}
	return VelocityPublicationAudit{state: &velocityPublicationAudit{owner: r.state, lease: lease, owned: owned, cut: cut, exported: exported, publication: publication, command: i.CommandID, record: record}}, nil
}

// ConfirmPublicationAudited stages the retained canonical record in the existing
// sole primary publication-confirmation transaction. Audit failure rolls back
// confirmation. An already-confirmed publication accepts only the byte-identical
// stored record, never a fresh event. Commit acknowledgement ambiguity returns
// UnknownCommitError bound to the original command; reconcile this same intent.
// Default ConfirmPublication remains unaudited. This operation never activates
// healthy admission, performs native IO under SQL locks or emits lifecycle data.
func (r VelocityRecovery) ConfirmPublicationAudited(ctx context.Context, i VelocityPublicationAudit) error {
	if r.state == nil || i.state == nil || i.state.owner != r.state {
		return identity.InvalidInputError{Field: "velocity_publication_audit"}
	}
	s := i.state
	return r.publication(ctx, s.lease, s.owned, s.cut, s.exported, s.publication, true, s)
}

func stageVelocityPublicationAudit(ctx context.Context, tx pgx.Tx, original *velocityPublicationAudit, first bool) error {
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
