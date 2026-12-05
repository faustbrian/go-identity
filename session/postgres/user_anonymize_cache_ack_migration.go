package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeCacheAcknowledgementMigrationSource installs the optional native
// identity/session/valkey acknowledgement after its durable progress history.
// Allocate an unused permanent positive Version within MaxInt64 and match the
// invalidator's Schema. Install this schema before enabling completion code.
//
// The migration creates one empty table and its guards, without scanning or
// rewriting existing progress or consumer history. Its foreign-key metadata
// lock wait is bounded to five seconds. Code rollback leaves original progress
// and immutable acknowledgements readable; there is no destructive downgrade.
type UserAnonymizeCacheAcknowledgementMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeCacheAcknowledgementMigrationSource{}

// Load constructs one transactional forward-only migration without I/O.
// Invalid input or cancelled context returns no partial history. Existing
// objects fail installation instead of silently adopting unverified storage.
func (s UserAnonymizeCacheAcknowledgementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_cache_acknowledgement_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(userAnonymizeCacheAcknowledgementSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	step, err := migrations.NewMigration(s.Version, "identity_session_user_anonymize_cache_acknowledgements", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

// LIFECYCLE_CASCADES requires acknowledgement to bind the actual committed
// consumer mutation. The insert guard therefore requires the exact exhausted
// progress revision and selected projection; it never creates another cursor.
const userAnonymizeCacheAcknowledgementSchemaSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE @schema@.user_anonymize_cache_acknowledgements (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/session/valkey' CHECK(consumer_id='identity/session/valkey'),
 projection_digest bytea NOT NULL CHECK(octet_length(projection_digest)=32 AND projection_digest<>decode(repeat('00',32),'hex')),
 progress_revision bigint NOT NULL CHECK(progress_revision>0),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,cascade_id,generation) REFERENCES @schema@.user_anonymize_cache_progress(tenant_id,cascade_id,generation)
);
CREATE FUNCTION @schema@.keep_user_anonymize_cache_acknowledgement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'user anonymization cache acknowledgement is immutable'
   USING ERRCODE='23514', CONSTRAINT='user_anonymize_cache_acknowledgement_guard';
 END IF;
 PERFORM 1 FROM @schema@.user_anonymize_cache_progress p
 WHERE (p.tenant_id,p.cascade_id,p.generation,p.consumer_id,p.projection_digest,p.revision)
  =(NEW.tenant_id,NEW.cascade_id,NEW.generation,NEW.consumer_id,NEW.projection_digest,NEW.progress_revision)
  AND p.exhausted FOR SHARE OF p;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'user anonymization cache acknowledgement requires exact exhausted progress'
   USING ERRCODE='23514', CONSTRAINT='user_anonymize_cache_acknowledgement_guard';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER user_anonymize_cache_acknowledgement_guard
 BEFORE INSERT OR UPDATE OR DELETE ON @schema@.user_anonymize_cache_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION @schema@.keep_user_anonymize_cache_acknowledgement();`
