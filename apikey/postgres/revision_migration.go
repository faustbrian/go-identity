package postgres

import (
	"context"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// RevisionMigrationSource adds the optional single retained modern revision
// beneath the existing configuration owner. It changes no current key or
// configuration and performs no backfill. The deployment runner must bound the
// brief referenced-configuration DDL lock before activating this profile.
// Rollback retains stored authority; no destructive down migration is supplied.
type RevisionMigrationSource struct{ Version migrations.Version }

func (s RevisionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, apikey.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_api_keys_retained_revision", migrations.TransactionModeDefault, revisionSQL, "")
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	return []migrations.Migration{step}, nil
}

// MigrateConfigurationRevision is explicit trusted deployment provisioning, not
// caller authentication. It atomically replaces the exact original active
// fingerprint and installs one subordinate retained revision. Initialize stays
// absent-only. No automatic retry or retained-history overwrite is performed.
// Cancellation can leave a committed transition; use CheckRevisionMigration to
// observe that exact installation rather than submitting a different cutoff.
func (s *Service) MigrateConfigurationRevision(ctx context.Context, tenant identity.TenantID, expectedVersion uint64) error {
	if s == nil || s.config == nil || ctx == nil || !scope(string(tenant)) || expectedVersion == 0 || expectedVersion == ^uint64(0) || s.config().RetainedRevision == nil {
		return apikey.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	oldSpec := s.config().RetainedRevision.Configuration.Spec()
	oldSpec.State = apikey.ConfigurationActive
	old, err := apikey.NewConfiguration(oldSpec)
	if err != nil {
		return err
	}
	oldDigest, err := configurationDigest(old)
	if err != nil {
		return err
	}
	current, err := configurationDigest(s.issuanceConfiguration)
	if err != nil {
		return err
	}
	retained, err := configurationDigest(s.config().RetainedRevision.Configuration)
	if err != nil {
		return err
	}
	n, err := s.pool.Raw().Exec(ctx, migrateRevisionSQL, string(tenant), s.issuanceConfiguration.Spec().ID, strconv.FormatUint(expectedVersion, 10), oldDigest[:], current[:], strconv.FormatUint(s.issuanceConfiguration.Spec().Revision, 10), strconv.FormatUint(oldSpec.Revision, 10), retained[:], s.config().RetainedRevision.VerifyUntil)
	if err != nil {
		return nativeError(ctx, err)
	}
	if n.RowsAffected() != 1 {
		return identity.ConflictError{}
	}
	return nil
}

// CheckRevisionMigration observes exact installed deployment state even after
// its verification cutoff. It supplies no renewable verification evidence.
func (s *Service) CheckRevisionMigration(ctx context.Context, tenant identity.TenantID) error {
	if s == nil || s.config == nil || ctx == nil || !scope(string(tenant)) || s.config().RetainedRevision == nil {
		return apikey.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	current := s.withConfiguration(s.issuanceConfiguration)
	parent, err := current.configurationAuthority(ctx, tenant)
	if err != nil {
		return err
	}
	return current.retainedAuthority(ctx, tenant, parent.Version)
}

const migrateRevisionSQL = `WITH advanced AS (
 UPDATE identity_api_keys.configurations SET configuration_digest=$5,authority_version=authority_version+1
 WHERE tenant_id=$1 AND configuration_id=$2 AND authority_version=$3::identity.version
 AND configuration_digest=$4 AND enabled AND authority_version<18446744073709551615
 AND clock_timestamp()<$9 AND NOT EXISTS(SELECT 1 FROM identity_api_keys.retained_revision WHERE tenant_id=$1 AND configuration_id=$2)
 RETURNING tenant_id,configuration_id,authority_version
)
INSERT INTO identity_api_keys.retained_revision(tenant_id,configuration_id,current_revision,current_digest,retained_revision,retained_digest,authority_version,verify_until,enabled)
SELECT tenant_id,configuration_id,$6::identity.version,$5,$7::identity.version,$8,authority_version,$9,true FROM advanced`

const revisionSQL = `CREATE TABLE identity_api_keys.retained_revision(
 tenant_id identity.directory_id NOT NULL,
 configuration_id identity.directory_id NOT NULL,
 current_revision identity.version NOT NULL,
 current_digest bytea NOT NULL CHECK(octet_length(current_digest)=32),
 retained_revision identity.version NOT NULL,
 retained_digest bytea NOT NULL CHECK(octet_length(retained_digest)=32),
 authority_version identity.version NOT NULL,
 verify_until timestamptz NOT NULL CHECK(isfinite(verify_until)),
 enabled boolean NOT NULL,
 PRIMARY KEY(tenant_id,configuration_id),
 FOREIGN KEY(tenant_id,configuration_id) REFERENCES identity_api_keys.configurations(tenant_id,configuration_id),
 CHECK(retained_revision<current_revision)
);`
