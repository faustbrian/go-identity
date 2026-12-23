package postgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-identity/apikey"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// OrganizationArchiveMigrationSource adds the opt-in checkpoint of the
// organization archive revoker. Install after the base and organization key
// schemas, before selecting the revoker. It touches no existing table and
// needs no backfill; there is no destructive down step.
type OrganizationArchiveMigrationSource struct{ Version migrations.Version }

func (s OrganizationArchiveMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, apikey.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_api_key_organization_archive_checkpoints", migrations.TransactionModeDefault, organizationArchiveCheckpointSQL, "")
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	return []migrations.Migration{step}, nil
}

const organizationArchiveCheckpointSQL = `CREATE TABLE identity_api_keys.organization_archive_checkpoints(
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 credential_version identity.version NOT NULL,
 version identity.version NOT NULL,
 state bytea NOT NULL CHECK(octet_length(state) BETWEEN 1 AND 393216),
 PRIMARY KEY(tenant_id,organization_id,credential_version)
);`

// CheckSchema only observes the selected checkpoint table and the required
// organization metadata index; it never provisions or repairs.
func (s *OrganizationArchiveRevoker) CheckSchema(ctx context.Context) error {
	if s == nil || ctx == nil {
		return apikey.ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.primary.config().MaximumDuration)
	defer cancel()
	var present bool
	if err := s.primary.pool.Raw().QueryRow(call, `SELECT to_regclass('identity_api_keys.organization_archive_checkpoints') IS NOT NULL`).Scan(&present); err != nil {
		return nativeError(call, err)
	}
	if !present {
		return apikey.ErrDenied
	}
	// The drive and the sweep page organization keys by (tenant_id,
	// organization_id, configuration_id, key_id); without the organization
	// metadata index both scan the whole key table.
	if err := s.primary.pool.Raw().QueryRow(call, `SELECT to_regclass('identity_api_keys.identity_api_keys_metadata_org_page') IS NOT NULL`).Scan(&present); err != nil {
		return nativeError(call, err)
	}
	if !present {
		return apikey.ErrDenied
	}
	return nil
}
