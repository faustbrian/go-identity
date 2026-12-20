package postgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-identity/apikey"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// DeletionMigrationSource adds only the opt-in native consumer checkpoint.
// Install after the existing key and M37 deletion schemas, before selecting
// this worker. It touches no existing rows/tables and requires no backfill.
// Reverting code retains unused evidence; no destructive down is supplied.
type DeletionMigrationSource struct{ Version migrations.Version }

func (s DeletionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, apikey.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_api_key_user_deletion_checkpoints", migrations.TransactionModeDefault, deletionCheckpointSQL, "")
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	return []migrations.Migration{step}, nil
}

const deletionCheckpointSQL = `CREATE TABLE identity_api_keys.deletion_checkpoints(
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 user_id identity.directory_id NOT NULL,
 version identity.version NOT NULL,
 state bytea NOT NULL CHECK(octet_length(state) BETWEEN 1 AND 393216),
 PRIMARY KEY(tenant_id,cascade_id,generation)
);`

// CheckSchema only observes the selected table; it never provisions or repairs.
func (s *DeletionContributor) CheckSchema(ctx context.Context) error {
	if s == nil || ctx == nil {
		return apikey.ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.primary.config().MaximumDuration)
	defer cancel()
	var present bool
	if err := s.primary.pool.Raw().QueryRow(call, `SELECT to_regclass('identity_api_keys.deletion_checkpoints') IS NOT NULL`).Scan(&present); err != nil {
		return nativeError(call, err)
	}
	if !present {
		return apikey.ErrDenied
	}
	return nil
}
