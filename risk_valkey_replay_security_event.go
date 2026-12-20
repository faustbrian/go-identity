package identity

import (
	"context"

	"github.com/faustbrian/go-audit"
)

// RiskValkeyReplayEventInput attributes durable acknowledgement of one original
// terminal recovery effect. Safe tenant/epoch, command, policy and trusted
// system actor attribution follow RiskValkeyUnavailableEventInput; no journal
// digest, position, native counter, key or token is accepted.
type RiskValkeyReplayEventInput RiskValkeyUnavailableEventInput

// BuildRiskValkeyReplay constructs identity.risk_valkey.replay. Succeeded/completed
// attests a single original effect only when its existing native primary owner
// commits the acknowledgement. It does not assert whole-replay completion,
// current native continuity, healthy admission or lifecycle delivery. Validation,
// cancellation, redaction and concurrency follow BuildRiskValkeyUnavailable.
func (b *IdentitySecurityEventV1) BuildRiskValkeyReplay(ctx context.Context, i RiskValkeyReplayEventInput) (audit.Record, error) {
	return b.buildRiskValkeyEpoch(ctx, "identity.risk_valkey.replay", RiskValkeyUnavailableEventInput(i))
}
