package identity

import (
	"context"

	"github.com/faustbrian/go-audit"
)

// RiskValkeyPublicationEventInput attributes the existing durable primary
// confirmation of the native owner's publication. It has the same safe epoch,
// original command and trusted system attribution as epoch invalidation, but
// is a distinct event contract. It contains no native keys, tokens or counters.
type RiskValkeyPublicationEventInput RiskValkeyUnavailableEventInput

// BuildRiskValkeyPublication constructs identity.risk_valkey.publish_epoch.
// Succeeded/completed describes the durable primary confirmation only if its
// native owner commits it. It does not attest current native continuity, healthy
// admission or lifecycle delivery. Validation, cancellation, redaction and
// concurrency semantics follow BuildRiskValkeyUnavailable.
func (b *IdentitySecurityEventV1) BuildRiskValkeyPublication(ctx context.Context, i RiskValkeyPublicationEventInput) (audit.Record, error) {
	return b.buildRiskValkeyEpoch(ctx, "identity.risk_valkey.publish_epoch", RiskValkeyUnavailableEventInput(i))
}
