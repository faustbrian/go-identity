package postgres

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/faustbrian/go-identity/apikey"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// ErrRetryHorizonExpired reports an exact retry of a command or verification
// attempt whose evidence PurgeCommandEvidence removed after its retry horizon.
// The original outcome is final and is never re-executed; only its disclosure
// expired. It is the domain apikey.ErrRetryHorizonExpired itself, so
// transports that import only the domain recognise it.
var ErrRetryHorizonExpired = apikey.ErrRetryHorizonExpired

// MinimumRetryHorizon is the shortest retry horizon PurgeCommandEvidence
// accepts.
const MinimumRetryHorizon = 24 * time.Hour

// maximumEvidencePurge bounds one PurgeCommandEvidence batch.
const maximumEvidencePurge = 1024

// MaximumRetryHorizon caps the horizon PurgeCommandEvidence accepts.
const MaximumRetryHorizon = 100 * 365 * 24 * time.Hour

// CommandEvidenceMigrationSource adds the commit time that ages command and
// verification-attempt evidence, after the native key history, in two steps.
// Version adds the column under a 2s lock timeout; the constant default needs
// no table rewrite, and existing rows age from the install. IndexVersion,
// above Version, builds the age index concurrently and must run outside a
// transaction. Drop an invalid concurrent build before retrying it;
// CheckCommandEvidenceSchema never accepts an invalid or unready index.
type CommandEvidenceMigrationSource struct {
	Version      migrations.Version
	IndexVersion migrations.Version
}

func (s CommandEvidenceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.IndexVersion <= s.Version || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, apikey.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	column, err := migrations.NewMigration(s.Version, "identity_api_keys_command_evidence_age", migrations.TransactionModeDefault, commandEvidenceColumnSQL, "")
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	index, err := migrations.NewMigration(s.IndexVersion, "identity_api_keys_command_effects_age", migrations.TransactionModeNone, commandEvidenceIndexSQL, "")
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	return []migrations.Migration{column, index}, nil
}

const commandEvidenceColumnSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity_api_keys.command_effects
 ADD COLUMN committed_at timestamptz NOT NULL DEFAULT now();`

const commandEvidenceIndexSQL = `CREATE INDEX CONCURRENTLY identity_api_keys_command_effects_age
 ON identity_api_keys.command_effects(committed_at,command_id);`

const commandEvidenceIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass('identity_api_keys.identity_api_keys_command_effects_age')
 AND i.indrelid=pg_catalog.to_regclass('identity_api_keys.command_effects')
 AND i.indisvalid AND i.indisready AND i.indislive
)`

// PurgeCommandEvidence deletes, oldest first, at most limit (1..1024) command
// and verification-attempt evidence rows committed more than horizon
// (MinimumRetryHorizon..MaximumRetryHorizon) ago by database time, across
// every tenant of the pool, and returns how many it deleted. It is a trusted
// maintenance call: no journal, audit, authorization or route, so purging
// evidence creates none. Legacy import provenance is permanent: evidence a
// legacy_imports row references is never purged. An exact retry of a purged
// command or attempt never re-executes, because the coordinator's command
// claim outlives the evidence; it returns ErrRetryHorizonExpired. Requires
// CommandEvidenceMigrationSource; call it until it returns less than limit.
func (s *Service) PurgeCommandEvidence(ctx context.Context, horizon time.Duration, limit int) (int64, error) {
	if s == nil || ctx == nil || horizon < MinimumRetryHorizon || horizon > MaximumRetryHorizon || limit < 1 || limit > maximumEvidencePurge {
		return 0, apikey.ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	var legacy bool
	if err := s.pool.Raw().QueryRow(call, `SELECT to_regclass('identity_api_keys.legacy_imports') IS NOT NULL`).Scan(&legacy); err != nil {
		return 0, nativeError(call, err)
	}
	provenance := ""
	if legacy {
		provenance = ` AND NOT EXISTS(SELECT 1 FROM identity_api_keys.legacy_imports l WHERE l.command_id=e.command_id)`
	}
	tag, err := s.pool.Raw().Exec(call, `DELETE FROM identity_api_keys.command_effects WHERE command_id IN (
 SELECT e.command_id FROM identity_api_keys.command_effects e WHERE e.committed_at < now() - $1::bigint * interval '1 microsecond'`+provenance+`
 ORDER BY e.committed_at,e.command_id LIMIT $2)`, horizon.Microseconds(), limit)
	if err != nil {
		return 0, nativeError(call, err)
	}
	return tag.RowsAffected(), nil
}

// CheckCommandEvidenceSchema reports whether CommandEvidenceMigrationSource is
// installed with a valid, ready age index; it never provisions or repairs.
func (s *Service) CheckCommandEvidenceSchema(ctx context.Context) error {
	if s == nil || ctx == nil {
		return apikey.ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	var present bool
	if err := s.pool.Raw().QueryRow(call, commandEvidenceIndexReadySQL).Scan(&present); err != nil {
		return nativeError(call, err)
	}
	if !present {
		return apikey.ErrDenied
	}
	return nil
}

// evidenceError maps a missing evidence row for a command the coordinator
// already reported committed to ErrRetryHorizonExpired: effects commit with
// their command, so only PurgeCommandEvidence removes them. Other errors map
// as nativeError.
func evidenceError(ctx context.Context, err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrRetryHorizonExpired
	}
	return nativeError(ctx, err)
}
