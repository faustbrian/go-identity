package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeCacheInvalidationMigrationSource installs the optional durable
// confirmed-prefix table after the identity anonymization consumer history and
// native session issuance/target histories. Version is a permanently allocated
// unused positive migration version within MaxInt64, and Schema must match the
// native session configuration. Install before enabling the cache worker.
//
// This creates an empty table and guards only: no retained issuance, earlier
// migration or consumer history is rewritten or scanned. Metadata lock waiting
// is bounded to five seconds. An absent row is zero progress; an empty first
// page may create only exhausted zero-count progress. Projection and generation
// are immutable, the native bytewise cursor and count advance monotonically,
// and an exhausted row is retained unchanged. Rollback of code leaves evidence
// and guards intact; no destructive downgrade or cache acknowledgement exists.
type UserAnonymizeCacheInvalidationMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeCacheInvalidationMigrationSource{}

// Load constructs one transactional forward-only migration without I/O.
// Invalid configuration or cancelled context returns no partial history.
// Existing schema objects fail installation rather than being silently adopted.
func (s UserAnonymizeCacheInvalidationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_cache_invalidation_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(userAnonymizeCacheInvalidationSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	step, err := migrations.NewMigration(s.Version, "identity_session_user_anonymize_cache_progress", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

// LIFECYCLE_CASCADES requires consumer work to remain generation-bound. This
// subordinate prefix is not an acknowledgement; C collation matches the native
// retained session ID enumeration and Go's bytewise continuation comparison.
const userAnonymizeCacheInvalidationSchemaSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE @schema@.user_anonymize_cache_progress (
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/session/valkey' CHECK(consumer_id='identity/session/valkey'),
 projection_digest bytea NOT NULL CHECK(octet_length(projection_digest)=32 AND projection_digest<>decode(repeat('00',32),'hex')),
 revision bigint NOT NULL CHECK(revision>0),
 after_session_id text COLLATE "C" NOT NULL,
 confirmed_count bigint NOT NULL CHECK(confirmed_count>=0),
 exhausted boolean NOT NULL,
 PRIMARY KEY(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id),
 CHECK((confirmed_count=0 AND after_session_id='' AND exhausted AND revision=1) OR
  (confirmed_count>0 AND after_session_id ~ '^[!-~]{1,128}$')),
 CHECK(confirmed_count::numeric<=revision::numeric*32 AND revision::numeric<=confirmed_count::numeric+1),
 CHECK(revision::numeric<=confirmed_count::numeric OR exhausted)
);
CREATE FUNCTION @schema@.keep_user_anonymize_cache_progress() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'user anonymization cache progress is retained'
   USING ERRCODE='23514', CONSTRAINT='user_anonymize_cache_progress_guard';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision IS DISTINCT FROM 1::bigint OR NEW.confirmed_count>32 THEN
   RAISE EXCEPTION 'user anonymization cache progress must start with one bounded page'
    USING ERRCODE='23514', CONSTRAINT='user_anonymize_cache_progress_guard';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.exhausted OR
  (NEW.tenant_id,NEW.cascade_id,NEW.generation,NEW.consumer_id,NEW.projection_digest)
   IS DISTINCT FROM (OLD.tenant_id,OLD.cascade_id,OLD.generation,OLD.consumer_id,OLD.projection_digest)
  OR NEW.revision::numeric IS DISTINCT FROM OLD.revision::numeric+1
  OR NEW.confirmed_count<OLD.confirmed_count OR NEW.confirmed_count::numeric>OLD.confirmed_count::numeric+32 THEN
  RAISE EXCEPTION 'user anonymization cache progress requires an exact bounded successor'
   USING ERRCODE='23514', CONSTRAINT='user_anonymize_cache_progress_guard';
 END IF;
 IF NEW.confirmed_count=OLD.confirmed_count THEN
  IF NEW.after_session_id IS DISTINCT FROM OLD.after_session_id OR NOT NEW.exhausted THEN
   RAISE EXCEPTION 'unchanged user anonymization cache cursor must exhaust'
    USING ERRCODE='23514', CONSTRAINT='user_anonymize_cache_progress_guard';
  END IF;
 ELSIF NEW.after_session_id<=OLD.after_session_id THEN
  RAISE EXCEPTION 'user anonymization cache progress must advance the native cursor'
   USING ERRCODE='23514', CONSTRAINT='user_anonymize_cache_progress_guard';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER user_anonymize_cache_progress_guard
 BEFORE INSERT OR UPDATE OR DELETE ON @schema@.user_anonymize_cache_progress FOR EACH ROW
 EXECUTE FUNCTION @schema@.keep_user_anonymize_cache_progress();`
