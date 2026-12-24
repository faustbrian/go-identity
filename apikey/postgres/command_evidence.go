package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/faustbrian/go-identity/apikey"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// ErrRetryHorizonExpired reports an exact retry of a command or verification
// attempt whose evidence PurgeCommandEvidence removed after its retry horizon.
// The original outcome is final and is never re-executed; only its disclosure
// expired.
var ErrRetryHorizonExpired = errors.New("apikey/postgres: retry horizon expired")

// MinimumRetryHorizon is the shortest retry horizon PurgeCommandEvidence
// accepts.
const MinimumRetryHorizon = 24 * time.Hour

// maximumEvidencePurge bounds one PurgeCommandEvidence batch.
const maximumEvidencePurge = 1024

// CommandEvidenceMigrationSource adds the commit time that ages command and
// verification-attempt evidence, after the native key history. Existing rows
// age from the install. Apply with bounded DDL and lock deadlines: the
// transactional index build blocks concurrent key writers until commit.
type CommandEvidenceMigrationSource struct{ Version migrations.Version }

func (s CommandEvidenceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return metadataIndexMigration(ctx, s.Version, "identity_api_keys_command_evidence_age", commandEvidenceSQL)
}

const commandEvidenceSQL = `ALTER TABLE identity_api_keys.command_effects
 ADD COLUMN committed_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX identity_api_keys_command_effects_age
 ON identity_api_keys.command_effects(committed_at,command_id);`

// PurgeCommandEvidence deletes, oldest first, at most limit (1..1024) command
// and verification-attempt evidence rows committed more than horizon (at
// least MinimumRetryHorizon) ago by database time, across every tenant of the
// pool, and returns how many it deleted. It is a trusted maintenance call: no
// journal, audit, authorization or route, so purging evidence creates none.
// An exact retry of a purged command or attempt never re-executes, because the
// coordinator's command claim outlives the evidence; it returns
// ErrRetryHorizonExpired. Requires CommandEvidenceMigrationSource; call it
// repeatedly until it returns less than limit.
func (s *Service) PurgeCommandEvidence(ctx context.Context, horizon time.Duration, limit int) (int64, error) {
	if s == nil || ctx == nil || horizon < MinimumRetryHorizon || limit < 1 || limit > maximumEvidencePurge {
		return 0, apikey.ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	tag, err := s.pool.Raw().Exec(call, `DELETE FROM identity_api_keys.command_effects WHERE command_id IN (
 SELECT command_id FROM identity_api_keys.command_effects WHERE committed_at < now() - $1::bigint * interval '1 microsecond'
 ORDER BY committed_at,command_id LIMIT $2)`, horizon.Microseconds(), limit)
	if err != nil {
		return 0, nativeError(call, err)
	}
	return tag.RowsAffected(), nil
}

// CheckCommandEvidenceSchema reports whether CommandEvidenceMigrationSource is
// installed; it never provisions or repairs.
func (s *Service) CheckCommandEvidenceSchema(ctx context.Context) error {
	if s == nil || ctx == nil {
		return apikey.ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	var present bool
	if err := s.pool.Raw().QueryRow(call, `SELECT to_regclass('identity_api_keys.identity_api_keys_command_effects_age') IS NOT NULL`).Scan(&present); err != nil {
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
