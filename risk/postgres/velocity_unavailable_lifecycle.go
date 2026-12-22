package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/jackc/pgx/v5"
)

// RiskEpochUnavailableLifecycleWriter is the configured durable outbox owner
// for exactly risk_valkey.epoch_unavailable.v1. It is not a request callback or
// a generic canonical-event sink. Persist receives the original native
// transaction and closed metadata only after the locked owner rechecked the
// published epoch and its lifecycle revision. It must use the existing outbox
// binding, uniqueness and pruning owner and must not commit, roll back, retain
// the transaction or perform network IO. The bool is true only for newly
// accepted persistence and false only for an exact retained duplicate.
type RiskEpochUnavailableLifecycleWriter interface {
	RiskEpochUnavailableSchema() identity.LifecycleEventSchemaV1
	PersistRiskEpochUnavailable(context.Context, pgx.Tx, kernel.RiskEpochUnavailableLifecycle) (inserted bool, err error)
}

// VelocityUnavailableLifecycle retains one original withdrawal event identity
// with the existing unavailable audit and configured outbox owner. Zero is
// invalid; formatting and serialization are redacted. EventID is metadata, not
// commit proof.
type VelocityUnavailableLifecycle struct{ state *velocityUnavailableLifecycle }
type velocityUnavailableLifecycle struct {
	owner  *velocityRecovery
	audit  *velocityUnavailableAudit
	writer RiskEpochUnavailableLifecycleWriter
	event  identity.LifecycleEventID
}

// EventID returns only the original canonical identity; zero returns empty.
func (i VelocityUnavailableLifecycle) EventID() identity.LifecycleEventID {
	if i.state == nil {
		return ""
	}
	return i.state.event
}
func (VelocityUnavailableLifecycle) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.VelocityUnavailableLifecycle(redacted)")
}
func (VelocityUnavailableLifecycle) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (VelocityUnavailableLifecycle) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// PrepareUnavailableLifecycle selects the exact closed durable writer and
// allocates one retained event identity for an existing unavailable audit. It
// performs no database or native IO. Retain the returned value: a fresh
// allocation cannot reconcile an earlier commit.
func (r VelocityRecovery) PrepareUnavailableLifecycle(ctx context.Context, a VelocityUnavailableAudit, writer RiskEpochUnavailableLifecycleWriter) (VelocityUnavailableLifecycle, error) {
	invalid := identity.InvalidInputError{Field: "velocity_unavailable_lifecycle"}
	if ctx == nil {
		return VelocityUnavailableLifecycle{}, invalid
	}
	if err := ctx.Err(); err != nil {
		return VelocityUnavailableLifecycle{}, err
	}
	if r.state == nil || a.state == nil || a.state.owner != r.state || writer == nil || writer.RiskEpochUnavailableSchema() != identity.LifecycleRiskEpochUnavailableV1 ||
		a.state.record.Action() != "identity.risk_valkey.mark_unavailable" {
		return VelocityUnavailableLifecycle{}, invalid
	}
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		return VelocityUnavailableLifecycle{}, err
	}
	return VelocityUnavailableLifecycle{state: &velocityUnavailableLifecycle{owner: r.state, audit: a.state, writer: writer, event: event}}, nil
}

// InvalidateHealthyLifecycle is InvalidateHealthyAudited that also withdraws
// the published epoch's lifecycle: in the same native transaction it advances
// the epoch's lifecycle revision from its publication head by one and stages one
// risk_valkey.epoch_unavailable.v1 through the outbox owner. An epoch whose
// publication was never recorded as a lifecycle event emits nothing. Retrying
// the same value after an ambiguous commit accepts only the retained exact
// duplicate. A commit acknowledgement error is UnknownCommitError bound to the
// original audit command.
func (r VelocityRecovery) InvalidateHealthyLifecycle(ctx context.Context, i VelocityUnavailableLifecycle) error {
	if r.state == nil || i.state == nil || i.state.owner != r.state || i.state.audit == nil || i.state.audit.owner != r.state {
		return identity.InvalidInputError{Field: "velocity_unavailable_lifecycle"}
	}
	return r.invalidateHealthy(ctx, i.state.audit.healthy, i.state.audit, i.state)
}

// velocityWithdrawal is the attribution and retained identity of one epoch
// withdrawal event.
type velocityWithdrawal struct {
	writer      RiskEpochUnavailableLifecycleWriter
	event       identity.LifecycleEventID
	command     identity.CommandID
	correlation identity.CommandID
	actor       identity.SubjectID
	policy      uint64
	policyID    string
	occurred    time.Time
}

func (i *velocityUnavailableLifecycle) withdrawal() (velocityWithdrawal, error) {
	a := i.audit
	policy, err := strconv.ParseUint(a.record.Policy().Version, 10, 64)
	if err != nil || policy == 0 {
		return velocityWithdrawal{}, identity.UnavailableError{}
	}
	return velocityWithdrawal{writer: i.writer, event: i.event, command: a.command, correlation: identity.CommandID(a.record.Context().CorrelationID()),
		actor: identity.SubjectID(a.record.Actor().ID()), policy: policy, occurred: a.record.OccurredAt()}, nil
}

// persistEpochWithdrawal runs inside the owner's transaction under the scope
// lock, before the state change. first is true when this transaction performs
// the withdrawal and false when it reconciles an already-withdrawn epoch. A
// withdrawal advances the lifecycle revision from a publication head by one,
// so each activation is withdrawn at most once; an epoch with no recorded
// publication event emits nothing.
func (s *velocityRecovery) persistEpochWithdrawal(ctx context.Context, tx pgx.Tx, tenant string, epoch [16]byte, w velocityWithdrawal, first bool) error {
	if w.writer == nil || w.writer.RiskEpochUnavailableSchema() != identity.LifecycleRiskEpochUnavailableV1 {
		return identity.UnavailableError{}
	}
	var text string
	var withdrawnText *string
	var retained []byte
	if err := tx.QueryRow(ctx, `SELECT lifecycle_revision::text,unavailable_lifecycle_revision::text,unavailable_lifecycle_event_id FROM `+s.journal.schema+`.velocity_epochs WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, tenant, s.journal.namespace, epoch[:]).Scan(&text, &withdrawnText, &retained); err != nil {
		return identity.UnavailableError{}
	}
	revision, err := strconv.ParseUint(text, 10, 64)
	if err != nil || strconv.FormatUint(revision, 10) != text || revision == math.MaxUint64 {
		return identity.UnavailableError{}
	}
	var withdrawn uint64
	if withdrawnText != nil {
		withdrawn, err = strconv.ParseUint(*withdrawnText, 10, 64)
		if err != nil || strconv.FormatUint(withdrawn, 10) != *withdrawnText || withdrawn < 2 || withdrawn > revision {
			return identity.UnavailableError{}
		}
	}
	if revision == 0 {
		return nil
	}
	eventBytes, err := base64.RawURLEncoding.DecodeString(string(w.event))
	if err != nil || len(eventBytes) != 16 {
		return identity.UnavailableError{}
	}
	before, after := revision, revision+1
	if first {
		// A withdrawal head is not a first withdrawal: emit nothing and let the
		// owner's state change proceed, as retirement does.
		if withdrawn == revision {
			return nil
		}
	} else {
		// Our committed invalidation may have met a withdrawal head that is
		// not ours and emitted nothing (see the first path). The caller has
		// already proved our audit committed; reconcile as a no-op.
		if withdrawn == revision && len(retained) == 16 && string(retained) != string(eventBytes) {
			return nil
		}
		if withdrawn != revision || string(retained) != string(eventBytes) {
			return identity.UnavailableError{}
		}
		before, after = revision-1, revision
	}
	envelope, err := identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: w.event, Schema: identity.LifecycleRiskEpochUnavailableV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateRiskVelocityEpochV1, AggregateID: identity.SubjectID(base64.RawURLEncoding.EncodeToString(epoch[:])), AggregateVersion: after,
		TenantID: identity.TenantID(tenant), CommandID: w.command, OccurredAtMicroseconds: w.occurred.UTC().UnixMicro(), PolicyVersion: w.policy,
		Actor: identity.LifecycleActorV1{Kind: authorization.SubjectServiceAccount, ID: w.actor}, CorrelationID: w.correlation,
		EpochUnavailable: identity.LifecycleRiskEpochUnavailablePayloadV1{BeforeVersion: before},
	})
	if err != nil {
		return identity.UnavailableError{}
	}
	projection, err := kernel.NewRiskEpochUnavailableLifecycle(envelope)
	if err != nil {
		return identity.UnavailableError{}
	}
	inserted, err := w.writer.PersistRiskEpochUnavailable(ctx, tx, projection)
	var conflict identity.ConflictError
	if errors.As(err, &conflict) {
		return conflict
	}
	if err != nil || inserted != first {
		return velocityPublicationError(ctx, identity.UnavailableError{})
	}
	if first {
		tag, err := tx.Exec(ctx, `UPDATE `+s.journal.schema+`.velocity_epochs SET lifecycle_revision=$4::numeric,unavailable_lifecycle_revision=$4::numeric,unavailable_lifecycle_event_id=$5 WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3 AND lifecycle_revision=$6::numeric`,
			tenant, s.journal.namespace, epoch[:], strconv.FormatUint(after, 10), eventBytes, strconv.FormatUint(before, 10))
		if err != nil || tag.RowsAffected() != 1 {
			return identity.UnavailableError{}
		}
	}
	return nil
}

// VelocityRetirementLifecycleInput is trusted service attribution for the
// withdrawal event and retirement audit a retiring acquisition emits, never
// request data. IDs use the canonical internal form. Each emitting acquisition
// needs a distinct command: the command keys the outbox binding, so reusing
// one for a second withdrawal is refused with ConflictError.
type VelocityRetirementLifecycleInput struct {
	CommandID, CorrelationID identity.CommandID
	WorkerActorID            identity.SubjectID
	PolicyID                 string
}

// AcquireRetiringLifecycle is Acquire that also withdraws the lifecycle of the
// epoch whose publication it ends. When a new boot epoch retires the previous
// epoch, or a same-epoch takeover clears its publication, and that epoch's
// lifecycle head is an unwithdrawn publication event, the same acquisition
// transaction advances its lifecycle revision once and stages
// risk_valkey.epoch_unavailable.v1 through the outbox owner. This holds
// whatever the epoch's state and whether or not a Renew or Restart already
// cleared the confirmation: the published head would otherwise stand forever.
// A head that is already a withdrawal, or no recorded publication, emits
// nothing. Renew itself never emits. A later publication of the same epoch
// supersedes an earlier withdrawal with a new head. The event carries no
// cause; the same transaction stages the protected
// identity.risk_valkey.retire_epoch audit with the same command, worker and
// correlation, so the cause joins through the command ID. An outbox failure
// aborts the acquisition. A retried call after an ambiguous result finds the
// head already withdrawn and emits nothing more.
func (r VelocityRecovery) AcquireRetiringLifecycle(ctx context.Context, tenant string, epoch [16]byte, i VelocityRetirementLifecycleInput, writer RiskEpochUnavailableLifecycleWriter) (VelocityRecoveryLease, error) {
	invalid := identity.InvalidInputError{Field: "velocity_retirement_lifecycle"}
	if ctx == nil {
		return VelocityRecoveryLease{}, invalid
	}
	if r.state == nil || writer == nil || writer.RiskEpochUnavailableSchema() != identity.LifecycleRiskEpochUnavailableV1 {
		return VelocityRecoveryLease{}, invalid
	}
	for _, id := range []string{string(i.CommandID), string(i.CorrelationID), string(i.WorkerActorID), i.PolicyID} {
		if _, err := identity.ParseCommandID(id); err != nil {
			return VelocityRecoveryLease{}, invalid
		}
	}
	admission, err := r.state.journal.policy.Admit("identity.password.signin")
	if err != nil || admission.PolicyVersion == 0 {
		return VelocityRecoveryLease{}, invalid
	}
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		return VelocityRecoveryLease{}, err
	}
	return r.acquire(ctx, tenant, epoch, &velocityWithdrawal{writer: writer, event: event, command: i.CommandID, correlation: i.CorrelationID, actor: i.WorkerActorID, policy: admission.PolicyVersion, policyID: i.PolicyID})
}

// withdrawEndedPublication runs in the acquisition transaction before the
// epoch is retired or its publication is cleared. It emits only for an
// unwithdrawn publication head and never treats a withdrawal head as a first
// withdrawal. The occurrence time is that transaction's primary time.
func (s *velocityRecovery) withdrawEndedPublication(ctx context.Context, tx pgx.Tx, tenant string, epochBytes []byte, w velocityWithdrawal, now time.Time) error {
	if len(epochBytes) != 16 {
		return identity.UnavailableError{}
	}
	var epoch [16]byte
	copy(epoch[:], epochBytes)
	var text string
	var withdrawnText *string
	if err := tx.QueryRow(ctx, `SELECT lifecycle_revision::text,unavailable_lifecycle_revision::text FROM `+s.journal.schema+`.velocity_epochs WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, tenant, s.journal.namespace, epochBytes).Scan(&text, &withdrawnText); err != nil {
		return identity.UnavailableError{}
	}
	if text == "0" || withdrawnText != nil && *withdrawnText == text {
		return nil
	}
	w.occurred = now.UTC()
	if err := stageVelocityRetirementAudit(ctx, tx, tenant, epoch, w); err != nil {
		return err
	}
	return s.persistEpochWithdrawal(ctx, tx, tenant, epoch, w, true)
}

// stageVelocityRetirementAudit stages the protected retire_epoch audit for one
// emitting acquisition in its transaction. A duplicate is refused: each
// emitting acquisition prepares a fresh record.
func stageVelocityRetirementAudit(ctx context.Context, tx pgx.Tx, tenant string, epoch [16]byte, w velocityWithdrawal) error {
	builder, err := identity.NewIdentitySecurityEventV1(clock.System{})
	if err != nil {
		return err
	}
	record, err := builder.BuildRiskValkeyRetirement(ctx, identity.RiskValkeyRetirementEventInput{
		OccurredAt: w.occurred, TenantID: identity.TenantID(tenant), EpochID: identity.SubjectID(base64.RawURLEncoding.EncodeToString(epoch[:])),
		CommandID: w.command, CorrelationID: w.correlation, WorkerActorID: w.actor, PolicyID: w.policyID, PolicyVersion: w.policy,
	})
	if err != nil {
		return err
	}
	writer, err := auditpg.NewTx(tx, auditpg.Config{MaxBatchRecords: 1, MaxBatchBytes: 16384})
	if err != nil {
		return identity.UnavailableError{}
	}
	result, err := writer.Stage(ctx, []audit.Record{record})
	if err != nil {
		return errors.Join(identity.UnavailableError{}, err)
	}
	if len(result.Results) != 1 || result.Results[0].RecordID != record.ID() || result.Results[0].Status != audit.AppendAccepted {
		return identity.ConflictError{CommandID: w.command}
	}
	return nil
}
