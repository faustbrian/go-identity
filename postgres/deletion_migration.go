package postgres

import (
	"context"
	"math"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// DeletionMigrationSource appends empty request/cascade tables after the native
// privacy-active fence. It changes no identity or historical migration. Apply
// this history before enabling the opt-in deletion owner.
type DeletionMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s DeletionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "deletion_migration"}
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
	var fenced bool
	for _, m := range history {
		if m.Version() <= previous || m.Version() >= s.Version || m.Name() == "identity_deletion_admission" {
			return nil, invalid
		}
		previous = m.Version()
		if m.Name() == "identity_user_anonymize_fence_validate" && exactUserAnonymizeFence(m, userAnonymizeFenceValidateSQL) {
			fenced = true
		}
	}
	if !fenced {
		return nil, invalid
	}
	next, err := migrations.NewMigration(s.Version, "identity_deletion_admission", migrations.TransactionModeDefault, deletionAdmissionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(slices.Clone(history), next), nil
}

const deletionAdmissionSQL = `SET LOCAL lock_timeout='2s';
CREATE TABLE identity.deletion_requests (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 operation text COLLATE "C" NOT NULL CHECK(operation='identity.deletion.request'),
 command_key bytea NOT NULL CHECK(octet_length(command_key)=16),
 intent_digest bytea NOT NULL CHECK(octet_length(intent_digest)=32),
 session_id identity.directory_id NOT NULL,
 session_version identity.version NOT NULL,
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 PRIMARY KEY(tenant_id,command_key),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,operation,command_key) REFERENCES identity.commands(tenant_id,purpose,command_id)
);
CREATE TABLE identity.deletion_cascades (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL CHECK(generation=1),
 operation text COLLATE "C" NOT NULL CHECK(operation='identity.deletion.confirm'),
 command_key bytea NOT NULL CHECK(octet_length(command_key)=16),
 request_key bytea NOT NULL CHECK(octet_length(request_key)=16),
 manifest_version text COLLATE "C" NOT NULL CHECK(manifest_version='identity-lifecycle-consumers-v1'),
 manifest_fingerprint bytea NOT NULL CHECK(octet_length(manifest_fingerprint)=32),
 user_version identity.version NOT NULL,
 authority_version identity.version NOT NULL,
 privacy_epoch identity.version NOT NULL,
 retention_policy_version identity.version NOT NULL,
 trigger_event_id text COLLATE "C" NOT NULL UNIQUE,
 requested_at timestamptz NOT NULL CHECK(isfinite(requested_at)),
 state text COLLATE "C" NOT NULL CHECK(state='pending'),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 UNIQUE(tenant_id,command_key),
 UNIQUE(tenant_id,request_key),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,operation,command_key) REFERENCES identity.commands(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,request_key) REFERENCES identity.deletion_requests(tenant_id,command_key)
);
CREATE TABLE identity.deletion_consumers (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 ordinal smallint NOT NULL CHECK(ordinal BETWEEN 0 AND 28),
 consumer_id text COLLATE "C" NOT NULL,
 contract_version bigint NOT NULL CHECK(contract_version BETWEEN 1 AND 4294967295),
 contract_fingerprint bytea NOT NULL CHECK(octet_length(contract_fingerprint)=32),
 acknowledgement_digest bytea CHECK(octet_length(acknowledgement_digest)=32),
 evidence_key_version bigint CHECK(evidence_key_version BETWEEN 1 AND 4294967295),
 applied_at timestamptz CHECK(isfinite(applied_at)),
 CHECK((acknowledgement_digest IS NULL AND evidence_key_version IS NULL AND applied_at IS NULL)
    OR (acknowledgement_digest IS NOT NULL AND evidence_key_version IS NOT NULL AND applied_at IS NOT NULL)),
 PRIMARY KEY(tenant_id,cascade_id,generation,consumer_id),
 UNIQUE(tenant_id,cascade_id,generation,ordinal),
 FOREIGN KEY(tenant_id,cascade_id,generation) REFERENCES identity.deletion_cascades(tenant_id,cascade_id,generation)
);`
