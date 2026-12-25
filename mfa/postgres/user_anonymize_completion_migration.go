package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMFACompletionMigrationSource adds the retained identity/mfa
// anonymization acknowledgement table. Install it after the native MFA
// storage, every selected MFA eraser's storage and the anonymization-cascade
// schema, before selecting UserAnonymizeMFACompletion. It creates one empty
// table under a bounded lock and rewrites no existing row. Keep it on runtime
// rollback: retained evidence stays readable and is never rewritten.
type UserAnonymizeMFACompletionMigrationSource struct {
	Version migrations.Version
}

// Load returns the single forward-only phase without I/O.
func (s UserAnonymizeMFACompletionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_mfa_completion_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	migration, err := migrations.NewMigration(s.Version, "identity_mfa_user_anonymize_completion", migrations.TransactionModeDefault, userAnonymizeMFACompletionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{migration}, nil
}

const userAnonymizeMFACompletionSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE identity_mfa.user_anonymize_completions (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/mfa' CHECK(consumer_id='identity/mfa'),
 manifest_version text COLLATE "C" NOT NULL CHECK(manifest_version='identity-lifecycle-consumers-v1'),
 command_id identity.directory_id NOT NULL,
 privacy_epoch identity.version NOT NULL,
 checkpoint identity.version NOT NULL CHECK(checkpoint=1),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 UNIQUE(tenant_id,user_id,privacy_epoch),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)
);
CREATE FUNCTION identity_mfa.keep_user_anonymize_completion() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'MFA anonymization completion is immutable' USING ERRCODE='23514';
END;
$guard$;
CREATE TRIGGER user_anonymize_completion_guard BEFORE UPDATE OR DELETE
 ON identity_mfa.user_anonymize_completions FOR EACH ROW
 EXECUTE FUNCTION identity_mfa.keep_user_anonymize_completion();`
