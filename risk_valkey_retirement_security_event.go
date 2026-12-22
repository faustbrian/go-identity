package identity

import (
	"context"

	"github.com/faustbrian/go-audit"
)

// RiskValkeyRetirementEventInput attributes the durable end of one published
// epoch by a recovery acquisition that retires it or clears its publication.
// Safe tenant/epoch, command, policy and trusted system actor attribution
// follow RiskValkeyUnavailableEventInput; no lease token, journal position,
// native counter, key or credential is accepted.
type RiskValkeyRetirementEventInput RiskValkeyUnavailableEventInput

// BuildRiskValkeyRetirement constructs identity.risk_valkey.retire_epoch.
// Succeeded/completed describes the durable end of the epoch's publication
// only when its native primary owner commits the acquisition. Its command ID
// is the cause of the matching lifecycle withdrawal event. It does not assert
// native counter loss, healthy admission or lifecycle delivery. Validation,
// cancellation, redaction and concurrency follow BuildRiskValkeyUnavailable.
func (b *IdentitySecurityEventV1) BuildRiskValkeyRetirement(ctx context.Context, i RiskValkeyRetirementEventInput) (audit.Record, error) {
	return b.buildRiskValkeyEpoch(ctx, "identity.risk_valkey.retire_epoch", RiskValkeyUnavailableEventInput(i))
}
