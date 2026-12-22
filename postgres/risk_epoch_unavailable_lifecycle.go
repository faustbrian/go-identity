package postgres

import (
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// RiskEpochUnavailableLifecycle is immutable closed outbox metadata, not native
// custody, current authority, Work, UoW or permission to invalidate an epoch.
// Only the locked native owner supplies the actual revision/time and original
// audit/activation. Construction cannot attest that provenance or commit.
// Zero is invalid; concurrent reads are safe and serialization is redacted.
// Its OperationID identity.risk_valkey.mark_unavailable is the fixed transport
// operation for every withdrawal, not its cause: a withdrawal emitted by a
// retiring acquisition or a same-epoch takeover carries the same operation, and
// its cause joins through the command ID to the identity.risk_valkey.retire_epoch
// or identity.risk_valkey.mark_unavailable audit.
type RiskEpochUnavailableLifecycle struct {
	state *riskEpochUnavailableLifecycle
}
type riskEpochUnavailableLifecycle struct{ record StagedLifecycle }

// NewRiskEpochUnavailableLifecycle validates only the closed canonical withdrawal
// envelope and derives the existing command/index transport ID. It performs no
// IO, clocks, mutation, ID generation, native custody check or publication.
func NewRiskEpochUnavailableLifecycle(envelope identity.LifecycleEnvelopeV1) (RiskEpochUnavailableLifecycle, error) {
	s := envelope.Record()
	if !envelope.Valid() || s.Schema != identity.LifecycleRiskEpochUnavailableV1 || s.AggregateKind != identity.LifecycleAggregateRiskVelocityEpochV1 {
		return RiskEpochUnavailableLifecycle{}, invalidLifecycle()
	}
	r := StagedLifecycle{ID: lifecycleEventID(s.CommandID, 0), CommandID: s.CommandID, TenantID: s.TenantID,
		OperationID: "identity.risk_valkey.mark_unavailable", EventType: string(s.Schema), EventIndex: 0,
		SubjectType: "risk_velocity_epoch", SubjectID: string(s.AggregateID), BeforeVersion: s.EpochUnavailable.BeforeVersion, AfterVersion: s.AggregateVersion,
		OccurredAt: time.UnixMicro(s.OccurredAtMicroseconds).UTC(), CanonicalEnvelope: envelope}
	return RiskEpochUnavailableLifecycle{state: &riskEpochUnavailableLifecycle{record: r}}, nil
}

// StagedLifecycle returns a caller-owned scalar projection of the exact fixed
// binding, never Coordinator staging, commit proof or mutable delivery state.
func (p RiskEpochUnavailableLifecycle) StagedLifecycle() (StagedLifecycle, error) {
	if p.state == nil {
		return StagedLifecycle{}, invalidLifecycle()
	}
	return p.state.record, nil
}

func (RiskEpochUnavailableLifecycle) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.RiskEpochUnavailableLifecycle(redacted)"))
}
func (RiskEpochUnavailableLifecycle) MarshalJSON() ([]byte, error) { return nil, invalidLifecycle() }
func (RiskEpochUnavailableLifecycle) MarshalText() ([]byte, error) { return nil, invalidLifecycle() }
