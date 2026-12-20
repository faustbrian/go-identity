package identity

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
)

// RiskValkeyUnavailableEventInput attributes the existing durable epoch
// invalidation, not a cache observation. EpochID is the canonical text of the
// original random 128-bit boot epoch, never a namespace digest or lease token.
// The native owner supplies its authoritative UTC time, trusted service actor
// and original command/policy. Construction attests neither authority nor commit.
// No native counter values, endpoints, credentials or provider facts are accepted.
type RiskValkeyUnavailableEventInput struct {
	OccurredAt               time.Time
	TenantID                 TenantID
	EpochID                  SubjectID
	CommandID, CorrelationID CommandID
	WorkerActorID            SubjectID
	PolicyID                 string
	PolicyVersion            uint64
}

// BuildRiskValkeyUnavailable constructs exactly identity.risk_valkey.mark_unavailable
// under identity.security.v1. Succeeded/completed describes the durable local
// invalidation only when its native owner commits it. Changes are redacted; the
// unchanged recovery generation is not fabricated into an aggregate version.
// This method never persists, emits a lifecycle event, retries or creates health.
// Nil/zero owners and unsafe attribution reject without a record; cancellation
// retains its identity. Clock and concurrency ownership follow IdentitySecurityEventV1.
func (b *IdentitySecurityEventV1) BuildRiskValkeyUnavailable(ctx context.Context, i RiskValkeyUnavailableEventInput) (audit.Record, error) {
	return b.buildRiskValkeyEpoch(ctx, "identity.risk_valkey.mark_unavailable", i)
}

func (b *IdentitySecurityEventV1) buildRiskValkeyEpoch(ctx context.Context, action string, i RiskValkeyUnavailableEventInput) (audit.Record, error) {
	if ctx == nil || b == nil || b.builder == nil || b.redactor == nil {
		return audit.Record{}, ErrInvalidSecurityEvent
	}
	if err := ctx.Err(); err != nil {
		return audit.Record{}, err
	}
	if i.OccurredAt.IsZero() || i.OccurredAt.Location() != time.UTC || !securityOpaqueID(string(i.TenantID)) || !securityOpaqueID(string(i.EpochID)) || !securityCommandID(i.CommandID) || !securityCommandID(i.CorrelationID) || !securityOpaqueID(string(i.WorkerActorID)) || !securityOpaqueID(i.PolicyID) || i.PolicyVersion == 0 {
		return audit.Record{}, ErrInvalidSecurityEvent
	}
	r, err := b.builder.Build(audit.RecordInput{
		OccurredAt: i.OccurredAt, Action: action, Outcome: audit.OutcomeSucceeded, ReasonCode: string(SecurityCompleted),
		Actor: audit.ActorInput{Kind: audit.ActorSystem, ID: string(i.WorkerActorID)}, Subject: audit.SubjectInput{Type: "risk_velocity_epoch", ID: string(i.EpochID)},
		Context: audit.ContextInput{TenantID: string(i.TenantID), CorrelationID: string(i.CorrelationID), CausationID: string(i.CommandID)},
		Policy:  audit.PolicyMetadata{PolicyID: i.PolicyID, Version: strconv.FormatUint(i.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(i.CommandID), "retention.class": "protected", "aggregate.type": "risk_velocity_epoch", "aggregate.id": string(i.EpochID)},
	})
	if err != nil {
		return audit.Record{}, ErrInvalidSecurityEvent
	}
	r, err = b.redactor.Redact(ctx, r)
	if err != nil {
		if ctx.Err() != nil {
			return audit.Record{}, ctx.Err()
		}
		return audit.Record{}, ErrInvalidSecurityEvent
	}
	return r, nil
}
