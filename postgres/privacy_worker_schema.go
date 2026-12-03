package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PrivacyExportWorkerMigrationSource appends lease custody to the existing
// export job row. Install both steps after the original job schema and before
// constructing a worker. Existing queued jobs are unchanged; installing this
// source does not claim work, publish data, or enable any endpoint.
type PrivacyExportWorkerMigrationSource struct {
	Base              migrations.Source
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = PrivacyExportWorkerMigrationSource{}

// Load appends two forward-only transactions while preserving the original
// job history. Separating validation keeps the existing rows writable while
// PostgreSQL checks them. The expansion does not backfill any custody.
func (s PrivacyExportWorkerMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "privacy_export_worker_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	hasPrivacyJobs := false
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, invalid
		}
		if migration.Name() == "identity_privacy_export_jobs" && migration.UpSQL() == privacyExportJobSQL {
			hasPrivacyJobs = true
		}
	}
	if !hasPrivacyJobs {
		return nil, invalid
	}
	install, err := migrations.NewMigration(s.Version, "identity_privacy_export_worker_lease", migrations.TransactionModeDefault, privacyExportWorkerLeaseSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_privacy_export_worker_validate", migrations.TransactionModeDefault, privacyExportWorkerValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), install, validate), nil
}

// A terminal row may retain the last claim's fence, which allows reconciliation
// to distinguish previously running work from a cancellation before any claim.
// Use plain numeric with a separate check: adding the constrained identity.version
// domain itself would force a rewrite while the populated job table is locked.
const privacyExportWorkerLeaseSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE identity.privacy_export_jobs
 ADD COLUMN worker_claim_id text COLLATE "C",
 ADD COLUMN worker_generation numeric,
 ADD COLUMN worker_lease_until timestamptz,
 ADD COLUMN worker_deadline timestamptz,
 ADD CONSTRAINT identity_privacy_export_worker_lease_shape CHECK (
  (num_nonnulls(worker_claim_id,worker_generation,worker_lease_until,worker_deadline)=0 AND status NOT IN ('running','ready')) OR
  (num_nonnulls(worker_claim_id,worker_generation,worker_lease_until,worker_deadline)=4 AND status<>'queued'
   AND worker_claim_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND worker_claim_id<>'AAAAAAAAAAAAAAAAAAAAAA'
   AND worker_generation BETWEEN 1 AND 18446744073709551615 AND scale(worker_generation)=0
   AND isfinite(worker_lease_until) AND isfinite(worker_deadline)
   AND requested_at<worker_lease_until AND worker_lease_until<=worker_deadline
   AND worker_deadline<timestamptz '10000-01-01 00:00:00+00')) NOT VALID;`

const privacyExportWorkerValidateSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE identity.privacy_export_jobs VALIDATE CONSTRAINT identity_privacy_export_worker_lease_shape;`
