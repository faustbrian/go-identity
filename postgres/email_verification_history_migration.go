package postgres

import (
	"context"
	"math"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// EmailVerificationHistoryMigrationSource adds empty forward-only native email
// metadata and birth-only coverage. It scans or backfills no users/identifiers.
// Install after identifier and lifecycle-position histories, before selecting
// TrackEmailVerificationHistory on every native writer in a new-user cohort.
type EmailVerificationHistoryMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s EmailVerificationHistoryMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "email_verification_history_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	positions := false
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, invalid
		}
		positions = positions || migration.UpSQL() == lifecyclePositionSchemaSQL
	}
	if !positions {
		return nil, invalid
	}
	step, err := migrations.NewMigration(s.Version, "identity_email_verification_history", migrations.TransactionModeDefault, emailVerificationHistorySQL, "")
	if err != nil {
		return nil, invalid
	}
	return append(slices.Clone(history), step), nil
}

const emailVerificationHistorySQL = `SET LOCAL lock_timeout='2s';
CREATE TABLE identity.email_verification_tracking (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 command_id identity.directory_id NOT NULL,
 PRIMARY KEY(tenant_id,user_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id)
);
CREATE TABLE identity.email_verification_history (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 identifier_id identity.directory_id NOT NULL,
 command_id identity.directory_id NOT NULL,
 identifier_version identity.version NOT NULL,
 verification_version identity.version NOT NULL,
 state smallint NOT NULL CHECK(state BETWEEN 1 AND 3),
 removed boolean NOT NULL,
 recorded_at timestamptz NOT NULL CHECK(recorded_at >= timestamptz '0001-01-01 00:00:00+00' AND recorded_at < timestamptz '10000-01-01 00:00:00+00'),
 verified_at timestamptz CHECK(verified_at >= timestamptz '0001-01-01 00:00:00+00' AND verified_at < timestamptz '10000-01-01 00:00:00+00'),
 PRIMARY KEY(tenant_id,user_id,identifier_id,identifier_version),
 UNIQUE(tenant_id,command_id,identifier_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.email_verification_tracking(tenant_id,user_id),
 CHECK(NOT removed OR state=3),
 CHECK(state<>1 OR verified_at IS NULL),
 CHECK(state<>2 OR verified_at IS NOT NULL),
 CHECK(verified_at IS NULL OR verified_at<=recorded_at)
);`
