package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/jackc/pgx/v5"
)

// VelocityPublicationLifecycle retains one original canonical event identity
// with the existing opaque publication audit/cut and configured outbox owner.
// It contains no caller projection, version, clock, callback or new journal.
// Zero is invalid; concurrent copies reconcile under the native scope lock.
// Formatting/serialization are redacted; EventID is metadata, not commit proof.
type VelocityPublicationLifecycle struct{ state *velocityPublicationLifecycle }
type velocityPublicationLifecycle struct {
	owner  *velocityRecovery
	audit  *velocityPublicationAudit
	writer RiskEpochPublicationLifecycleWriter
	event  identity.LifecycleEventID
}

// EventID returns only the original canonical identity; zero returns empty.
// It does not attest that any native, audit or outbox state committed.
func (i VelocityPublicationLifecycle) EventID() identity.LifecycleEventID {
	if i.state == nil {
		return ""
	}
	return i.state.event
}
func (VelocityPublicationLifecycle) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.VelocityPublicationLifecycle(redacted)")
}
func (VelocityPublicationLifecycle) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (VelocityPublicationLifecycle) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// PreparePublicationLifecycle selects the exact closed durable writer and
// allocates one retained event identity for an existing original audit intent.
// Preparation performs no database/native IO or revision/time sampling.
// Current custody remains the original lease/cut/publication; metadata grants none.
// Retain the returned value: fresh allocation cannot reconcile an old commit.
func (r VelocityRecovery) PreparePublicationLifecycle(ctx context.Context, a VelocityPublicationAudit, writer RiskEpochPublicationLifecycleWriter) (VelocityPublicationLifecycle, error) {
	invalid := identity.InvalidInputError{Field: "velocity_publication_lifecycle"}
	if ctx == nil {
		return VelocityPublicationLifecycle{}, invalid
	}
	if err := ctx.Err(); err != nil {
		return VelocityPublicationLifecycle{}, err
	}
	if r.state == nil || a.state == nil || a.state.owner != r.state || writer == nil || writer.RiskEpochPublicationSchema() != identity.LifecycleRiskEpochPublishedV1 ||
		a.state.record.Action() != "identity.risk_valkey.publish_epoch" || a.state.record.Actor().Kind() != audit.ActorSystem {
		return VelocityPublicationLifecycle{}, invalid
	}
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		return VelocityPublicationLifecycle{}, err
	}
	if err := ctx.Err(); err != nil {
		return VelocityPublicationLifecycle{}, err
	}
	return VelocityPublicationLifecycle{state: &velocityPublicationLifecycle{owner: r.state, audit: a.state, writer: writer, event: event}}, nil
}

// ConfirmPublicationLifecycle commits the original publication confirmation,
// existing security audit, actual native revision and matching canonical outbox
// event in the sole existing primary transaction. Missing migration/writer state,
// fresh replay, stale/foreign custody and mismatched retained metadata deny.
// Unknown commit retains the original audit command; retry this exact intent.
// No event is returned as commit proof, no native IO occurs under SQL locks,
// and no healthy admission or native Valkey truth is granted. Ordinary and
// audit-only confirmation paths preserve their existing defaults.
func (r VelocityRecovery) ConfirmPublicationLifecycle(ctx context.Context, i VelocityPublicationLifecycle) error {
	if r.state == nil || i.state == nil || i.state.owner != r.state || i.state.audit == nil || i.state.audit.owner != r.state {
		return identity.InvalidInputError{Field: "velocity_publication_lifecycle"}
	}
	s := i.state.audit
	return r.publicationLifecycle(ctx, s.lease, s.owned, s.cut, s.exported, s.publication, true, s, i.state)
}

// Called only by the original publication transaction after its native cut and
// current primary lease were reauthenticated under the existing exclusive scope
// lock. The counter belongs to actual canonical epoch transitions, not lease
// generation. Default paths never read these optional migration columns.
func (s *velocityRecovery) persistPublicationLifecycle(ctx context.Context, tx pgx.Tx, l *velocityRecoveryLease, original *velocityPublicationLifecycle, occurred time.Time, first bool) error {
	if original == nil || original.owner != s || original.audit == nil || original.audit.owner != s || original.audit.lease.state != l ||
		original.writer == nil || original.writer.RiskEpochPublicationSchema() != identity.LifecycleRiskEpochPublishedV1 {
		return identity.UnavailableError{}
	}
	var text string
	var retained []byte
	if err := tx.QueryRow(ctx, `SELECT lifecycle_revision::text,publication_lifecycle_event_id FROM `+s.journal.schema+`.velocity_epochs WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, l.tenant, s.journal.namespace, l.epoch[:]).Scan(&text, &retained); err != nil {
		return identity.UnavailableError{}
	}
	revision, err := strconv.ParseUint(text, 10, 64)
	if err != nil || strconv.FormatUint(revision, 10) != text || revision == 0 && len(retained) != 0 {
		return identity.UnavailableError{}
	}
	if revision > 0 {
		if _, err := identity.ParseLifecycleEventID(base64.RawURLEncoding.EncodeToString(retained)); err != nil {
			return identity.UnavailableError{}
		}
	}
	eventBytes, err := base64.RawURLEncoding.DecodeString(string(original.event))
	if err != nil || len(eventBytes) != 16 {
		return identity.UnavailableError{}
	}
	before, after := revision, revision
	if first {
		if revision == math.MaxUint64 {
			return identity.UnavailableError{}
		}
		after++
	} else {
		if revision == 0 || string(retained) != string(eventBytes) {
			return identity.UnavailableError{}
		}
		before--
	}
	a := original.audit
	policy, err := strconv.ParseUint(a.record.Policy().Version, 10, 64)
	if err != nil || policy == 0 {
		return identity.UnavailableError{}
	}
	envelope, err := identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: original.event, Schema: identity.LifecycleRiskEpochPublishedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateRiskVelocityEpochV1, AggregateID: identity.SubjectID(base64.RawURLEncoding.EncodeToString(l.epoch[:])), AggregateVersion: after,
		TenantID: identity.TenantID(l.tenant), CommandID: a.command, OccurredAtMicroseconds: occurred.UTC().UnixMicro(), PolicyVersion: policy,
		Actor: identity.LifecycleActorV1{Kind: authorization.SubjectServiceAccount, ID: identity.SubjectID(a.record.Actor().ID())}, CorrelationID: identity.CommandID(a.record.Context().CorrelationID()),
		EpochPublished: identity.LifecycleRiskEpochPublishedPayloadV1{BeforeVersion: before},
	})
	if err != nil {
		return identity.UnavailableError{}
	}
	projection, err := kernel.NewRiskEpochPublicationLifecycle(envelope)
	if err != nil {
		return identity.UnavailableError{}
	}
	inserted, err := original.writer.PersistRiskEpochPublication(ctx, tx, projection)
	if err != nil || inserted != first {
		return velocityPublicationError(ctx, identity.UnavailableError{})
	}
	if first {
		tag, err := tx.Exec(ctx, `UPDATE `+s.journal.schema+`.velocity_epochs SET lifecycle_revision=$4::numeric,publication_lifecycle_event_id=$5 WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3 AND lifecycle_revision=$6::numeric`, l.tenant, s.journal.namespace, l.epoch[:], strconv.FormatUint(after, 10), eventBytes, strconv.FormatUint(before, 10))
		if err != nil || tag.RowsAffected() != 1 {
			return identity.UnavailableError{}
		}
	}
	return nil
}
