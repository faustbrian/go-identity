package postgres

import (
	"context"
	"math"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeCascadeMigrationSource adds empty admission and consumer
// snapshot tables to a history containing both user anonymization fence
// migrations. Apply this optional history before enabling native admission.
// It neither changes users nor advances any authority.
type UserAnonymizeCascadeMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeCascadeMigrationSource{}

// Load appends the forward migration without database access or history edits.
func (s UserAnonymizeCascadeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_cascade_migration"}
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
	var installed, validated bool
	for _, migration := range history {
		if migration.Version() <= previous || migration.Version() >= s.Version {
			return nil, invalid
		}
		previous = migration.Version()
		switch migration.Name() {
		case "identity_user_anonymize_fence":
			if installed || !exactUserAnonymizeFence(migration, userAnonymizeFenceSQL) {
				return nil, invalid
			}
			installed = true
		case "identity_user_anonymize_fence_validate":
			if !installed || validated || !exactUserAnonymizeFence(migration, userAnonymizeFenceValidateSQL) {
				return nil, invalid
			}
			validated = true
		case "identity_user_anonymize_cascade":
			return nil, invalid
		}
	}
	if !validated {
		return nil, invalid
	}
	forward, err := migrations.NewMigration(s.Version, "identity_user_anonymize_cascade", migrations.TransactionModeDefault, userAnonymizeCascadeSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(slices.Clone(history), forward), nil
}

func exactUserAnonymizeFence(m migrations.Migration, sql string) bool {
	return m.UpSQL() == sql && m.DownSQL() == "" && m.TransactionMode() == migrations.TransactionModeDefault
}

// Only the two new tables are indexed/validated. The timeout bounds the
// reference locks on the existing user and original command-journal tables.
// Consumer snapshots are immutable admission records, not acknowledgements.
const userAnonymizeCascadeSQL = `SET LOCAL lock_timeout = '2s';
CREATE TABLE identity.user_anonymize_cascades (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK (cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 user_id identity.directory_id NOT NULL,
 command_key bytea NOT NULL,
 operation text COLLATE "C" NOT NULL CHECK (operation='identity.user.anonymize'),
 generation identity.version NOT NULL CHECK (generation=1),
 manifest_version text COLLATE "C" NOT NULL CHECK (manifest_version='identity-lifecycle-consumers-v1'),
 manifest_fingerprint bytea NOT NULL CHECK (octet_length(manifest_fingerprint)=32 AND manifest_fingerprint<>decode(repeat('00',32),'hex')),
 before_user_version identity.version NOT NULL,
 user_version identity.version NOT NULL CHECK (user_version=before_user_version+1),
 before_authority_version identity.version NOT NULL,
 authority_version identity.version NOT NULL CHECK (authority_version=before_authority_version+1),
 before_privacy_epoch identity.version NOT NULL,
 privacy_epoch identity.version NOT NULL CHECK (privacy_epoch=before_privacy_epoch+1),
 legal_hold boolean NOT NULL,
 legal_hold_version identity.version NOT NULL,
 retention_policy_version identity.version NOT NULL,
 trigger_event_id text COLLATE "C" NOT NULL UNIQUE,
 trigger_event_type text COLLATE "C" NOT NULL CHECK (trigger_event_type='identity.anonymization_requested.v1'),
 trigger_schema_version integer NOT NULL CHECK (trigger_schema_version=1),
 requested_at timestamptz NOT NULL CHECK (isfinite(requested_at)),
 deadline timestamptz NOT NULL CHECK (isfinite(deadline) AND deadline>requested_at),
 state text COLLATE "C" NOT NULL CHECK (state='pending'),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 UNIQUE (tenant_id,operation,command_key),
 UNIQUE (tenant_id,user_id,privacy_epoch),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,operation,command_key) REFERENCES identity.commands(tenant_id,purpose,command_id)
);
CREATE TABLE identity.user_anonymize_consumers (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 ordinal smallint NOT NULL CHECK (ordinal BETWEEN 0 AND 27),
 consumer_id text COLLATE "C" NOT NULL CHECK (octet_length(consumer_id) BETWEEN 1 AND 128),
 contract_version bigint NOT NULL CHECK (contract_version BETWEEN 1 AND 4294967295),
 contract_fingerprint bytea NOT NULL CHECK (octet_length(contract_fingerprint)=32 AND contract_fingerprint<>decode(repeat('00',32),'hex')),
 PRIMARY KEY(tenant_id,cascade_id,generation,consumer_id),
 UNIQUE (tenant_id,cascade_id,generation,ordinal),
 FOREIGN KEY(tenant_id,cascade_id,generation) REFERENCES identity.user_anonymize_cascades(tenant_id,cascade_id,generation)
);`
