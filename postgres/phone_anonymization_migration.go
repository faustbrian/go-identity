package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PhoneAnonymizationMigrationSource follows the native pending-cascade, phone
// verification history and identifier retirement-batch migrations
// (EmailAnonymizationRetirementMigrationSource). It adds the identity/phone
// anonymization checkpoint and the digest-only retired verification history;
// existing directory and history rows are not rewritten. Forward-only.
type PhoneAnonymizationMigrationSource struct{ Version migrations.Version }

// Load returns the one forward-only expansion without I/O.
func (s PhoneAnonymizationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "phone_anonymization_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "identity_phone_anonymization", migrations.TransactionModeDefault, phoneAnonymizationSQL, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{m}, nil
}

// The retired history holds no user ID or raw identifier: identifier and
// command IDs are keyed digests under a retained identifier key, and every
// row carries retain_until from the identifier-reuse cooldown.
const phoneAnonymizationSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity.phone_verification_history_retired (
 tenant_id identity.directory_id NOT NULL,
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 identifier_digest bytea NOT NULL CHECK(octet_length(identifier_digest)=32),
 command_digest bytea NOT NULL CHECK(octet_length(command_digest)=32),
 identifier_version identity.version NOT NULL,
 verification_version identity.version NOT NULL,
 state smallint NOT NULL CHECK(state BETWEEN 1 AND 3),
 removed boolean NOT NULL,
 recorded_at timestamptz NOT NULL CHECK(isfinite(recorded_at)),
 verified_at timestamptz CHECK(verified_at IS NULL OR isfinite(verified_at)),
 retired_at timestamptz NOT NULL CHECK(isfinite(retired_at)),
 retain_until timestamptz NOT NULL CHECK(isfinite(retain_until) AND retain_until>=retired_at),
 PRIMARY KEY(tenant_id,key_version,identifier_digest,identifier_version),
 CHECK(NOT removed OR state=3),
 CHECK(state<>1 OR verified_at IS NULL),
 CHECK(state<>2 OR verified_at IS NOT NULL),
 CHECK(verified_at IS NULL OR verified_at<=recorded_at)
);
CREATE INDEX identity_phone_verification_history_retired_expiry ON identity.phone_verification_history_retired(tenant_id,retain_until);
CREATE TABLE identity.phone_lifecycle_checkpoints (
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
 history_count integer NOT NULL CHECK(history_count BETWEEN 0 AND 1024),
 tracking_deleted boolean NOT NULL,
 outcome text COLLATE "C" NOT NULL CHECK(outcome IN ('applied','not-applicable')),
 occurred_at timestamptz NOT NULL,
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL,
 PRIMARY KEY(tenant_id,snapshot_id,generation),
 CHECK((outcome='not-applicable')=(retired_count=0 AND history_count=0 AND NOT tracking_deleted)),
 FOREIGN KEY(tenant_id,subject_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,snapshot_id,generation) REFERENCES identity.user_anonymize_cascades(tenant_id,cascade_id,generation)
);
CREATE FUNCTION identity.keep_phone_lifecycle_checkpoint() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'phone lifecycle checkpoint is immutable'; END $$;
CREATE TRIGGER keep_phone_lifecycle_checkpoint BEFORE UPDATE OR DELETE ON identity.phone_lifecycle_checkpoints
 FOR EACH ROW EXECUTE FUNCTION identity.keep_phone_lifecycle_checkpoint();`
