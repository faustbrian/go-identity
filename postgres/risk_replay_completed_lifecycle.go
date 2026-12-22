package postgres

import (
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// RiskReplayCompletedLifecycle is immutable closed outbox metadata for one
// recovery lease generation's completed journal replay. It is not native
// custody, current health, an activated epoch, Work, UoW or permission to admit
// a velocity debit. Only the locked native owner supplies the actual boot epoch,
// generation and closure time; construction cannot attest that provenance or
// commit. Zero is invalid; concurrent reads are safe and serialization is
// redacted.
type RiskReplayCompletedLifecycle struct {
	state *riskReplayCompletedLifecycle
}
type riskReplayCompletedLifecycle struct{ record StagedLifecycle }

// NewRiskReplayCompletedLifecycle validates only the closed canonical replay
// completion envelope and derives the existing command/index transport ID. The
// version is the lease generation, which is non-contiguous, so BeforeVersion is
// zero rather than an invented predecessor. It performs no IO, clocks,
// mutation, ID generation, native custody check or publication.
func NewRiskReplayCompletedLifecycle(envelope identity.LifecycleEnvelopeV1) (RiskReplayCompletedLifecycle, error) {
	s := envelope.Record()
	if !envelope.Valid() || s.Schema != identity.LifecycleRiskReplayCompletedV1 || s.AggregateKind != identity.LifecycleAggregateRiskVelocityReplayV1 {
		return RiskReplayCompletedLifecycle{}, invalidLifecycle()
	}
	r := StagedLifecycle{ID: lifecycleEventID(s.CommandID, 0), CommandID: s.CommandID, TenantID: s.TenantID,
		OperationID: "identity.risk_valkey.complete_replay", EventType: string(s.Schema), EventIndex: 0,
		SubjectType: "risk_velocity_replay", SubjectID: string(s.AggregateID), BeforeVersion: 0, AfterVersion: s.AggregateVersion,
		OccurredAt: time.UnixMicro(s.OccurredAtMicroseconds).UTC(), CanonicalEnvelope: envelope}
	return RiskReplayCompletedLifecycle{state: &riskReplayCompletedLifecycle{record: r}}, nil
}

// StagedLifecycle returns a caller-owned scalar projection of the exact fixed
// binding, never Coordinator staging, commit proof or mutable delivery state.
func (p RiskReplayCompletedLifecycle) StagedLifecycle() (StagedLifecycle, error) {
	if p.state == nil {
		return StagedLifecycle{}, invalidLifecycle()
	}
	return p.state.record, nil
}

func (RiskReplayCompletedLifecycle) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.RiskReplayCompletedLifecycle(redacted)"))
}
func (RiskReplayCompletedLifecycle) MarshalJSON() ([]byte, error) { return nil, invalidLifecycle() }
func (RiskReplayCompletedLifecycle) MarshalText() ([]byte, error) { return nil, invalidLifecycle() }
