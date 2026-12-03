package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// GlobalAuthorityCascadeMigrationSource appends the deployment-scoped cleanup
// admission to a history already containing DirectoryAuthorityMigrationSource.
// Apply the forward migration before enabling GlobalAuthorityAdvanceService.
// It adds empty tables; it neither backfills nor advances any authority.
type GlobalAuthorityCascadeMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = GlobalAuthorityCascadeMigrationSource{}

// Load supplies immutable forward-only SQL without accessing a database.
func (s GlobalAuthorityCascadeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "global_authority_cascade_migration"}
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
	if len(history) == 0 {
		return nil, invalid
	}
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, invalid
		}
	}
	forward, err := migrations.NewMigration(s.Version, "identity_global_authority_cascade", migrations.TransactionModeDefault, globalAuthorityCascadeSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), forward), nil
}

// Only the new empty tables are indexed/validated. The short timeout bounds
// acquisition of the FK locks on the two existing authority and journal tables.
const globalAuthorityCascadeSQL = `SET LOCAL lock_timeout = '2s';
CREATE TABLE identity.global_authority_cascades (
 cascade_id text COLLATE "C" PRIMARY KEY CHECK (cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 authority_id identity.directory_id NOT NULL REFERENCES identity.global_authorities(authority_id),
 before_version identity.version NOT NULL,
 after_version identity.version NOT NULL CHECK (after_version=before_version+1),
 generation identity.version NOT NULL CHECK (generation=1),
 manifest_version text COLLATE "C" NOT NULL CHECK (manifest_version='identity-lifecycle-consumers-v1'),
 event_type text COLLATE "C" NOT NULL CHECK (event_type IN ('authority.global_logged_out.v1','authority.global_compromised.v1')),
 event_id text COLLATE "C" NOT NULL UNIQUE,
 state text COLLATE "C" NOT NULL CHECK (state='pending'),
 partition_id identity.directory_id NOT NULL,
 operation text COLLATE "C" NOT NULL CHECK (operation='identity.authority.global-advance'),
 command_key bytea NOT NULL UNIQUE,
 requested_at timestamptz NOT NULL,
 UNIQUE (authority_id,after_version),
 FOREIGN KEY (partition_id,operation,command_key) REFERENCES identity.commands(tenant_id,purpose,command_id)
);
CREATE TABLE identity.global_authority_consumers (
 cascade_id text COLLATE "C" NOT NULL REFERENCES identity.global_authority_cascades(cascade_id),
 consumer_id text COLLATE "C" NOT NULL CHECK (octet_length(consumer_id) BETWEEN 1 AND 128),
 contract_version bigint NOT NULL CHECK (contract_version BETWEEN 1 AND 4294967295),
 contract_fingerprint bytea NOT NULL CHECK (octet_length(contract_fingerprint)=32 AND contract_fingerprint<>decode(repeat('00',32),'hex')),
 state text COLLATE "C" NOT NULL CHECK (state='pending'),
 PRIMARY KEY (cascade_id,consumer_id)
);`
