package postgres

import (
	"context"

	"github.com/faustbrian/go-identity/email"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// DeletionCheckpointMigrationSource follows the native pending-cascade and
// email retirement-batch migrations. It adds only this owner's non-PII durable
// terminal checkpoint; existing directory/history rows are not rewritten.
type DeletionCheckpointMigrationSource struct{ Version migrations.Version }

// Load returns this owner's forward-only checkpoint expansion without I/O.
func (s DeletionCheckpointMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 {
		return nil, email.InvalidLifecycleCheckpointError{}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "identity_email_deletion_checkpoints", migrations.TransactionModeDefault, emailDeletionCheckpointSQL, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{m}, nil
}

const emailDeletionCheckpointSQL = `SET LOCAL lock_timeout='2s';
CREATE SCHEMA IF NOT EXISTS identity_email;
CREATE TABLE identity_email.deletion_checkpoints (
 tenant_id identity.directory_id NOT NULL,
 subject_id identity.directory_id NOT NULL,
 snapshot_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 command_id text COLLATE "C" NOT NULL,
 user_version identity.version NOT NULL,
 privacy_epoch identity.version NOT NULL,
 policy_version identity.version NOT NULL,
 contributor_version bigint NOT NULL CHECK(contributor_version BETWEEN 1 AND 4294967295),
 contract_fingerprint bytea NOT NULL CHECK(octet_length(contract_fingerprint)=32),
 content_digest bytea NOT NULL CHECK(octet_length(content_digest)=32),
 retired_count integer NOT NULL CHECK(retired_count BETWEEN 0 AND 128),
 outcome text COLLATE "C" NOT NULL CHECK(outcome IN ('applied','not-applicable')),
 occurred_at timestamptz NOT NULL,
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL,
 PRIMARY KEY(tenant_id,snapshot_id,generation),
 FOREIGN KEY(tenant_id,subject_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,snapshot_id,generation) REFERENCES identity.deletion_cascades(tenant_id,cascade_id,generation)
);
CREATE FUNCTION identity_email.keep_deletion_checkpoint() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'email deletion checkpoint is immutable'; END $$;
CREATE TRIGGER keep_email_deletion_checkpoint BEFORE UPDATE OR DELETE ON identity_email.deletion_checkpoints
 FOR EACH ROW EXECUTE FUNCTION identity_email.keep_deletion_checkpoint();`
