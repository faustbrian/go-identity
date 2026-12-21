package postgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-identity/apikey"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UsageMigrationSource installs optional per-key sampled usage after the base
// key schema. Default verification never requires it. This creates only new
// state, without rewriting or backfilling existing keys. The exact key foreign
// key removes only its own observation on physical key removal. The runner must
// bound the brief referenced-key DDL lock before activating the usage profile.
// Reverting selected code retains the table; no destructive down step is supplied.
type UsageMigrationSource struct{ Version migrations.Version }

func (s UsageMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, apikey.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_api_keys_usage", migrations.TransactionModeDefault, usageSQL, "")
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	return []migrations.Migration{step}, nil
}

// time.Duration's largest microsecond-exact positive value is9223372036854775
// microseconds. The interval is an immutable observation bound, not authority.
const usageSQL = `CREATE TABLE identity_api_keys.usage(
 tenant_id identity.directory_id NOT NULL,
 configuration_id identity.directory_id NOT NULL,
 key_id identity.directory_id NOT NULL,
 last_used_at timestamptz NOT NULL CHECK(isfinite(last_used_at)),
 minimum_interval_us bigint NOT NULL CHECK(minimum_interval_us BETWEEN 1 AND 9223372036854775),
 PRIMARY KEY(tenant_id,configuration_id,key_id),
 FOREIGN KEY(tenant_id,configuration_id,key_id)
 REFERENCES identity_api_keys.keys(tenant_id,configuration_id,key_id) ON DELETE CASCADE
);`
