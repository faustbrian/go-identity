package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/jackc/pgx/v5"
)

// RiskReplayCompletedLifecycleWriter is the configured durable outbox owner for
// exactly risk_valkey.replay_completed.v1. It is not a request callback or a
// generic canonical-event sink. Persist receives the original native closure
// transaction and closed metadata only after the locked owner has rechecked
// the live lease and stable cut and inserted the native completion row. It
// must use the existing outbox binding, uniqueness and pruning owner and must
// not commit, roll back, retain the transaction or perform network IO. The
// bool is true only for newly accepted persistence.
type RiskReplayCompletedLifecycleWriter interface {
	RiskReplayCompletedSchema() identity.LifecycleEventSchemaV1
	PersistRiskReplayCompleted(context.Context, pgx.Tx, kernel.RiskReplayCompletedLifecycle) (inserted bool, err error)
}

// VelocityReplayCompletionInput is trusted service attribution, never request
// data. IDs use the canonical internal form. The native owner derives tenant,
// boot epoch, lease generation and policy version.
type VelocityReplayCompletionInput struct {
	CommandID, CorrelationID identity.CommandID
	WorkerActorID            identity.SubjectID
}

// VelocityReplayCompletion retains one original replay-completion event
// identity for one live recovery lease and the configured outbox owner. It is
// not custody, coverage or health. Zero is invalid; formatting and
// serialization are redacted.
type VelocityReplayCompletion struct{ state *velocityReplayCompletion }
type velocityReplayCompletion struct {
	owner  *velocityRecovery
	lease  *velocityRecoveryLease
	writer RiskReplayCompletedLifecycleWriter
	input  VelocityReplayCompletionInput
	event  identity.LifecycleEventID
	policy uint64
}

// EventID returns only the original canonical identity, not commit proof.
func (c VelocityReplayCompletion) EventID() identity.LifecycleEventID {
	if c.state == nil {
		return ""
	}
	return c.state.event
}
func (VelocityReplayCompletion) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.VelocityReplayCompletion(redacted)")
}
func (VelocityReplayCompletion) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (VelocityReplayCompletion) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// velocityReplayCompletionOperation binds the completion through the feature
// record path: the version is an imported, positive lease generation with no
// local predecessor, never a sequential successor of an earlier completion.
// It is local-only: it validates versions here and is never registered,
// staged or journaled. Its OperationID cannot equal the kernel transport
// operation identity.risk_valkey.complete_replay, because feature operation
// IDs admit only letters, digits and hyphens in each segment.
func velocityReplayCompletionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/risk", OperationID: "identity.risk-valkey.replay-completed", SchemaID: "identity-risk-valkey-replay-completed-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSnapshotImport}
}

// PrepareReplayCompletion selects the exact closed durable writer and allocates
// one event identity for the given live lease. It performs no database or
// native IO. Retain the returned value for retries of the same closure.
func (r VelocityRecovery) PrepareReplayCompletion(ctx context.Context, lease VelocityRecoveryLease, i VelocityReplayCompletionInput, writer RiskReplayCompletedLifecycleWriter) (VelocityReplayCompletion, error) {
	invalid := identity.InvalidInputError{Field: "velocity_replay_completion"}
	if ctx == nil {
		return VelocityReplayCompletion{}, invalid
	}
	if err := ctx.Err(); err != nil {
		return VelocityReplayCompletion{}, err
	}
	if r.state == nil || lease.state == nil || lease.state.owner != r.state || writer == nil || writer.RiskReplayCompletedSchema() != identity.LifecycleRiskReplayCompletedV1 {
		return VelocityReplayCompletion{}, invalid
	}
	for _, id := range []string{string(i.CommandID), string(i.CorrelationID), string(i.WorkerActorID)} {
		if _, err := identity.ParseCommandID(id); err != nil {
			return VelocityReplayCompletion{}, invalid
		}
	}
	if velocityReplayCompletionOperation().ValidateRecordVersions(0, lease.state.generation) != nil {
		return VelocityReplayCompletion{}, invalid
	}
	admission, err := r.state.journal.policy.Admit("identity.password.signin")
	if err != nil || admission.PolicyVersion == 0 {
		return VelocityReplayCompletion{}, invalid
	}
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		return VelocityReplayCompletion{}, err
	}
	return VelocityReplayCompletion{state: &velocityReplayCompletion{owner: r.state, lease: lease.state, writer: writer, input: i, event: event, policy: admission.PolicyVersion}}, nil
}

// PrepareCoveredClosureCompleted is PrepareCoveredClosure that also records the
// lease generation's replay completion in the same closure transaction. The
// first durable closure of a generation inserts the native completion row and
// its canonical risk_valkey.replay_completed.v1 event together; a later closure
// of the same generation finds the row and emits nothing. A generation never
// completes twice, and the event is history only, not health or admission.
func (r VelocityRecovery) PrepareCoveredClosureCompleted(ctx context.Context, c VelocityReplayCompletion) (VelocityRecoveryClosure, error) {
	if r.state == nil || c.state == nil || c.state.owner != r.state {
		return VelocityRecoveryClosure{}, identity.InvalidInputError{Field: "velocity_replay_completion"}
	}
	return r.primaryCompletedClosure(ctx, VelocityRecoveryLease{state: c.state.lease}, c.state)
}

// Called only inside the prepared closure transaction after the live lease and
// stable cut were rechecked under the exclusive scope lock.
func (s *velocityRecovery) persistReplayCompletion(ctx context.Context, tx pgx.Tx, l *velocityRecoveryLease, c *velocityReplayCompletion, occurred time.Time) error {
	if c == nil || c.owner != s || c.lease != l || c.writer == nil || c.writer.RiskReplayCompletedSchema() != identity.LifecycleRiskReplayCompletedV1 {
		return identity.UnavailableError{}
	}
	eventBytes, err := base64.RawURLEncoding.DecodeString(string(c.event))
	if err != nil || len(eventBytes) != 16 {
		return identity.UnavailableError{}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO `+s.journal.schema+`.velocity_replay_completions(tenant_id,namespace_digest,epoch,generation,event_id,command_id,completed_at) VALUES($1,$2,$3,$4::numeric,$5,$6,$7) ON CONFLICT (tenant_id,epoch,generation) DO NOTHING`,
		l.tenant, s.journal.namespace, l.epoch[:], strconv.FormatUint(l.generation, 10), eventBytes, string(c.input.CommandID), occurred)
	if err != nil {
		return velocityPublicationError(ctx, identity.UnavailableError{})
	}
	if tag.RowsAffected() == 0 {
		// This generation already completed in an earlier committed closure,
		// which persisted its event in the same transaction. Verify lineage.
		var namespace []byte
		if err := tx.QueryRow(ctx, `SELECT namespace_digest FROM `+s.journal.schema+`.velocity_replay_completions WHERE tenant_id=$1 AND epoch=$2 AND generation=$3::numeric`, l.tenant, l.epoch[:], strconv.FormatUint(l.generation, 10)).Scan(&namespace); err != nil || string(namespace) != string(s.journal.namespace) {
			return identity.UnavailableError{}
		}
		return nil
	}
	envelope, err := identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: c.event, Schema: identity.LifecycleRiskReplayCompletedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateRiskVelocityReplayV1, AggregateID: identity.SubjectID(base64.RawURLEncoding.EncodeToString(l.epoch[:])), AggregateVersion: l.generation,
		TenantID: identity.TenantID(l.tenant), CommandID: c.input.CommandID, OccurredAtMicroseconds: occurred.UTC().UnixMicro(), PolicyVersion: c.policy,
		Actor: identity.LifecycleActorV1{Kind: authorization.SubjectServiceAccount, ID: c.input.WorkerActorID}, CorrelationID: c.input.CorrelationID,
		ReplayCompleted: identity.LifecycleRiskReplayCompletedPayloadV1{Completed: true},
	})
	if err != nil {
		return identity.UnavailableError{}
	}
	projection, err := kernel.NewRiskReplayCompletedLifecycle(envelope)
	if err != nil {
		return identity.UnavailableError{}
	}
	staged, err := projection.StagedLifecycle()
	if err != nil || velocityReplayCompletionOperation().ValidateRecordVersions(staged.BeforeVersion, staged.AfterVersion) != nil {
		return identity.UnavailableError{}
	}
	inserted, err := c.writer.PersistRiskReplayCompleted(ctx, tx, projection)
	if err != nil || !inserted {
		return velocityPublicationError(ctx, identity.UnavailableError{})
	}
	return nil
}
