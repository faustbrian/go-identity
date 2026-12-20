package postgres

import (
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// RiskEpochPublicationLifecycle is immutable closed outbox metadata, not a
// native receipt, current authority, Work, UoW or permission to mutate an epoch.
// The native locked owner supplies the actual revision/time and original audit/
// cut. Native mutation APIs never accept this projection as authority input.
// Zero is invalid; concurrent reads are safe and serialization is redacted.
type RiskEpochPublicationLifecycle struct {
	state *riskEpochPublicationLifecycle
}
type riskEpochPublicationLifecycle struct{ record StagedLifecycle }

// NewRiskEpochPublicationLifecycle validates only the closed canonical risk
// publication envelope and derives the existing command/index transport ID.
// Construction performs no IO, clock reads, mutation, ID generation, native
// custody check or publication. It cannot attest caller metadata provenance.
func NewRiskEpochPublicationLifecycle(envelope identity.LifecycleEnvelopeV1) (RiskEpochPublicationLifecycle, error) {
	s := envelope.Record()
	if !envelope.Valid() || s.Schema != identity.LifecycleRiskEpochPublishedV1 || s.AggregateKind != identity.LifecycleAggregateRiskVelocityEpochV1 {
		return RiskEpochPublicationLifecycle{}, invalidLifecycle()
	}
	r := StagedLifecycle{ID: lifecycleEventID(s.CommandID, 0), CommandID: s.CommandID, TenantID: s.TenantID,
		OperationID: "identity.risk_valkey.publish_epoch", EventType: string(s.Schema), EventIndex: 0,
		SubjectType: "risk_velocity_epoch", SubjectID: string(s.AggregateID), BeforeVersion: s.EpochPublished.BeforeVersion, AfterVersion: s.AggregateVersion,
		OccurredAt: time.UnixMicro(s.OccurredAtMicroseconds).UTC(), CanonicalEnvelope: envelope}
	return RiskEpochPublicationLifecycle{state: &riskEpochPublicationLifecycle{record: r}}, nil
}

// StagedLifecycle returns a caller-owned scalar projection of the exact fixed
// risk publication binding. It is not Coordinator staging, commit or delivery.
// Mutable transport delivery state is deliberately absent.
func (p RiskEpochPublicationLifecycle) StagedLifecycle() (StagedLifecycle, error) {
	if p.state == nil {
		return StagedLifecycle{}, invalidLifecycle()
	}
	return p.state.record, nil
}

func (RiskEpochPublicationLifecycle) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.RiskEpochPublicationLifecycle(redacted)"))
}
func (RiskEpochPublicationLifecycle) MarshalJSON() ([]byte, error) { return nil, invalidLifecycle() }
func (RiskEpochPublicationLifecycle) MarshalText() ([]byte, error) { return nil, invalidLifecycle() }
