package identity

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
)

// RiskValkeyExhaustionEventInput registers risk_velocity_attempt attribution
// for the original native durable counter attempt. AttemptID and CommandID are
// that same canonical service-generated identity, never an identifier digest,
// raw idempotency key, fabricated pre-auth challenge or boot epoch. The native
// owner supplies tenant, original policy and authoritative declaration time.
type RiskValkeyExhaustionEventInput struct {
	OccurredAt               time.Time
	TenantID                 TenantID
	AttemptID                SubjectID
	CommandID, CorrelationID CommandID
	WorkerActorID            SubjectID
	PolicyID                 string
	PolicyVersion            uint64
}

// BuildRiskValkeyExhaustion constructs identity.risk_valkey.exhaust_window.
// Succeeded/completed describes recording an original exhausted committed
// declaration only when its native journal owner commits it. It is not a risk
// decision, proof of Valkey mutation, present exhaustion, health or lifecycle
// delivery. Counts, dimensions, windows, keys and provider data are not accepted.
// Changes are redacted; nil/unsafe inputs reject and context errors retain identity.
func (b *IdentitySecurityEventV1) BuildRiskValkeyExhaustion(ctx context.Context, i RiskValkeyExhaustionEventInput) (audit.Record, error) {
	if ctx == nil || b == nil || b.builder == nil || b.redactor == nil {
		return audit.Record{}, ErrInvalidSecurityEvent
	}
	if err := ctx.Err(); err != nil {
		return audit.Record{}, err
	}
	if i.OccurredAt.IsZero() || i.OccurredAt.Location() != time.UTC || !securityOpaqueID(string(i.TenantID)) || !securityOpaqueID(string(i.AttemptID)) || !securityCommandID(i.CommandID) || i.CommandID != CommandID(i.AttemptID) || !securityCommandID(i.CorrelationID) || !securityOpaqueID(string(i.WorkerActorID)) || !securityOpaqueID(i.PolicyID) || i.PolicyVersion == 0 {
		return audit.Record{}, ErrInvalidSecurityEvent
	}
	record, err := b.builder.Build(audit.RecordInput{
		OccurredAt: i.OccurredAt, Action: "identity.risk_valkey.exhaust_window", Outcome: audit.OutcomeSucceeded, ReasonCode: string(SecurityCompleted),
		Actor: audit.ActorInput{Kind: audit.ActorSystem, ID: string(i.WorkerActorID)}, Subject: audit.SubjectInput{Type: "risk_velocity_attempt", ID: string(i.AttemptID)},
		Context: audit.ContextInput{TenantID: string(i.TenantID), CorrelationID: string(i.CorrelationID), CausationID: string(i.CommandID)},
		Policy:  audit.PolicyMetadata{PolicyID: i.PolicyID, Version: strconv.FormatUint(i.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(i.CommandID), "retention.class": "protected", "aggregate.type": "risk_velocity_attempt", "aggregate.id": string(i.AttemptID)},
	})
	if err != nil {
		return audit.Record{}, ErrInvalidSecurityEvent
	}
	record, err = b.redactor.Redact(ctx, record)
	if err != nil {
		if ctx.Err() != nil {
			return audit.Record{}, ctx.Err()
		}
		return audit.Record{}, ErrInvalidSecurityEvent
	}
	return record, nil
}
