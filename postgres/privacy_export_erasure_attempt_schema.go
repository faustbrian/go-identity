package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PrivacyExportErasureAttemptMigrationSource adds an optional exact-object
// erasure attempt journal after publication metadata has been validated.
// Load performs no I/O and enables no worker; existing objects are untouched.
// The source is safe for concurrent use if Base is safe for concurrent use.
type PrivacyExportErasureAttemptMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = PrivacyExportErasureAttemptMigrationSource{}

// Load appends one transactional, forward-only migration to independently
// owned history. Version must follow every base version, and Base must contain
// the unchanged publication expansion and validation in that order. Invalid
// composition returns InvalidInputError; cancellation and base errors survive.
func (s PrivacyExportErasureAttemptMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "privacy_export_erasure_attempt_migration"}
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
	var previous migrations.Version
	var expanded, validated bool
	for _, migration := range history {
		if migration.Version() <= previous || migration.Version() >= s.Version {
			return nil, invalid
		}
		previous = migration.Version()
		switch migration.Name() {
		case "identity_privacy_export_object_publication":
			if expanded || migration.UpSQL() != privacyExportObjectPublicationSQL ||
				migration.DownSQL() != "" || migration.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalid
			}
			expanded = true
		case "identity_privacy_export_object_publication_validate":
			if !expanded || validated || migration.UpSQL() != privacyExportObjectPublicationValidateSQL ||
				migration.DownSQL() != "" || migration.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalid
			}
			validated = true
		}
	}
	if !validated {
		return nil, invalid
	}
	next, err := migrations.NewMigration(s.Version, "identity_privacy_export_erasure_attempts", migrations.TransactionModeDefault, privacyExportErasureAttemptSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), next), nil
}

// LIFECYCLE_CASCADES.md's export-object erasure contract requires a durable
// attempt before delete I/O, not fabricated evidence for older object rows.
// Custody and attempts outlive jobs, so deleting an object must not cascade.
const privacyExportErasureAttemptSQL = `SET LOCAL lock_timeout = '2s';
CREATE TABLE identity.privacy_export_erasure_attempts (
 operation_id text COLLATE "C" PRIMARY KEY CHECK(operation_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND operation_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 export_id text COLLATE "C" NOT NULL,
 object_generation numeric NOT NULL CHECK(object_generation BETWEEN 1 AND 18446744073709551615 AND scale(object_generation)=0),
 erasure_generation numeric NOT NULL CHECK(erasure_generation BETWEEN 1 AND 18446744073709551615 AND scale(erasure_generation)=0),
 legal_hold_version numeric NOT NULL CHECK(legal_hold_version BETWEEN 1 AND 18446744073709551615 AND scale(legal_hold_version)=0),
 manifest_digest bytea CHECK(octet_length(manifest_digest)=32 AND manifest_digest<>decode(repeat('00',32),'hex')),
 object_ref_digest bytea NOT NULL CHECK(octet_length(object_ref_digest)=32 AND object_ref_digest<>decode(repeat('00',32),'hex')),
 snapshot_digest bytea NOT NULL CHECK(octet_length(snapshot_digest)=32 AND snapshot_digest<>decode(repeat('00',32),'hex')),
 privacy_epoch numeric NOT NULL CHECK(privacy_epoch BETWEEN 1 AND 18446744073709551615 AND scale(privacy_epoch)=0),
 reservation_claim_id text COLLATE "C" NOT NULL CHECK(reservation_claim_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND reservation_claim_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 reserved_at timestamptz NOT NULL CHECK(isfinite(reserved_at) AND reserved_at>=timestamptz '0001-01-01 00:00:00+00' AND reserved_at<timestamptz '10000-01-01 00:00:00+00'),
 started_at timestamptz NOT NULL CHECK(isfinite(started_at) AND started_at>=timestamptz '0001-01-01 00:00:00+00' AND started_at<timestamptz '10000-01-01 00:00:00+00'),
 observed_at timestamptz,
 evidence text COLLATE "C",
 UNIQUE(export_id,object_generation,erasure_generation),
 FOREIGN KEY(export_id,object_generation) REFERENCES identity.privacy_export_objects(export_id,worker_generation),
 CHECK(started_at>=reserved_at),
 CONSTRAINT identity_privacy_export_erasure_attempt_evidence CHECK (
  (observed_at IS NULL AND evidence IS NULL) OR
  (observed_at IS NOT NULL AND evidence IS NOT NULL
   AND evidence IN ('delete-acknowledged','confirmed-absent')
   AND isfinite(observed_at) AND observed_at>=started_at
   AND observed_at<timestamptz '10000-01-01 00:00:00+00'))
);`
