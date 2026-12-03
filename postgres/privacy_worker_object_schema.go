package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PrivacyExportObjectMigrationSource adds durable object custody to an
// already migrated privacy worker. The original job and identity rows are
// untouched. The schema alone claims no object and enables no endpoint.
type PrivacyExportObjectMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = PrivacyExportObjectMigrationSource{}

// Load appends one forward-only transaction. Existing worker lease history
// remains authoritative rather than fabricating object rows for old jobs.
func (s PrivacyExportObjectMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "privacy_export_object_migration"}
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
	var lease, validation bool
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, invalid
		}
		if migration.Name() == "identity_privacy_export_worker_lease" && migration.UpSQL() == privacyExportWorkerLeaseSQL {
			lease = true
		}
		if lease && migration.Name() == "identity_privacy_export_worker_validate" && migration.UpSQL() == privacyExportWorkerValidateSQL {
			validation = true
		}
	}
	if !validation {
		return nil, invalid
	}
	next, err := migrations.NewMigration(s.Version, "identity_privacy_export_objects", migrations.TransactionModeDefault, privacyExportObjectSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), next), nil
}

// Custody outlives failed or cancelled jobs so foreign-key deletion must not
// cascade. ReserveObject only creates staging rows; publication and erasure
// need their own guarded transitions before any public feature is enabled.
const privacyExportObjectSQL = `SET LOCAL lock_timeout = '2s';
CREATE TABLE identity.privacy_export_objects (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 export_id text COLLATE "C" NOT NULL,
 worker_generation identity.version NOT NULL,
 object_id text COLLATE "C" NOT NULL CHECK(object_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND object_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 object_ref_digest bytea NOT NULL CHECK(octet_length(object_ref_digest)=32),
 snapshot_digest bytea NOT NULL CHECK(octet_length(snapshot_digest)=32),
 privacy_epoch identity.version NOT NULL,
 claim_id text COLLATE "C" NOT NULL CHECK(claim_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND claim_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 created_at timestamptz NOT NULL CHECK(isfinite(created_at) AND created_at >= '0001-01-01 00:00:00+00'::timestamptz AND created_at < '10000-01-01 00:00:00+00'::timestamptz),
 status text COLLATE "C" NOT NULL CHECK(status IN ('staging','sealed','published','erasure-pending','erasure-outcome-unknown','erased','retained-encrypted-under-hold')),
 PRIMARY KEY(export_id,worker_generation),
 UNIQUE(object_id),
 FOREIGN KEY(tenant_id,user_id,export_id) REFERENCES identity.privacy_export_jobs(tenant_id,user_id,export_id)
);`
