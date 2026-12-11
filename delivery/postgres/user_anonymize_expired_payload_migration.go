package postgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-identity/delivery"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeExpiredPayloadMigrationSource installs the expiry-ordered,
// partial account index. Install after the original-account projection phase
// of UserAnonymizePayloadMigrationSource using the native runner outside any
// transaction. Allocate Version after the existing history. This does not
// rewrite delivery data or enable the worker.
// As with the preceding concurrent build, interrupted installation may leave
// an invalid index; inspect the catalog and use explicit migration recovery.
type UserAnonymizeExpiredPayloadMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeExpiredPayloadMigrationSource{}

// Load selects one forward-only concurrent index migration without I/O.
func (s UserAnonymizeExpiredPayloadMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, delivery.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_delivery_expired_payload_account", migrations.TransactionModeNone, expiredPayloadIndexSQL, "")
	if err != nil {
		return nil, delivery.ErrUnavailable
	}
	return []migrations.Migration{step}, nil
}

// The queued index sorts by state and effect, not deadline. A busy account can
// retain many live uncertain effects, so a filter on that path is not a bound.
const expiredPayloadIndexSQL = `CREATE INDEX CONCURRENTLY identity_delivery_expired_payload_account
 ON identity.delivery_intents(deployment,tenant_id,(identity.delivery_binding_user(binding_aad) COLLATE "C"),expires_at,effect_id)
 WHERE ciphertext IS NOT NULL AND identity.delivery_binding_user(binding_aad) IS NOT NULL
 AND state IN ('submitted','outcome-unknown');`
