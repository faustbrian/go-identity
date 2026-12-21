package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// CanonicalSessionCacheMigrationSource expands the existing single-session
// revocation journal with optional exact canonical-event and cache-confirmation
// metadata. Apply Version before enabling CanonicalCacheCheckpoint. Existing
// rows remain unselected; no backfill, new inbox or cache/session payload exists.
// The metadata-only ALTER uses a five-second lock budget. ValidationVersion is
// a distinct later constraint-validation step. Both are positive unused permanent
// allocations after RevokeOneMigrationSource. Reverting code leaves retained
// metadata and guards intact; no destructive down migration is provided.
type CanonicalSessionCacheMigrationSource struct {
	Schema            string
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load returns the additive expansion and separately committed validation.
// It performs no I/O, scans or mutation and rejects invalid/cancelled input.
func (s CanonicalSessionCacheMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_canonical_cache_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Schema}.Sanitize()
	expand, err := migrations.NewMigration(s.Version, "identity_session_canonical_cache_checkpoint", migrations.TransactionModeDefault,
		strings.ReplaceAll(canonicalSessionCacheExpansionSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_session_canonical_cache_checkpoint_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='5s'; ALTER TABLE `+schema+`.session_revocations VALIDATE CONSTRAINT canonical_session_cache_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

const canonicalSessionCacheExpansionSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE @schema@.session_revocations
 ADD COLUMN canonical_event_id bytea,
 ADD COLUMN canonical_event_digest bytea,
 ADD COLUMN cache_projection_digest bytea,
 ADD COLUMN cache_confirmed_at timestamptz,
 ADD CONSTRAINT canonical_session_cache_shape CHECK (
  (canonical_event_id IS NULL AND canonical_event_digest IS NULL AND cache_projection_digest IS NULL AND cache_confirmed_at IS NULL) OR
  (canonical_event_id IS NOT NULL AND octet_length(canonical_event_id)=16 AND canonical_event_id<>decode(repeat('00',16),'hex') AND
   canonical_event_digest IS NOT NULL AND octet_length(canonical_event_digest)=32 AND
   (cache_projection_digest IS NULL OR (octet_length(cache_projection_digest)=32 AND cache_projection_digest<>decode(repeat('00',32),'hex'))) AND
   (cache_confirmed_at IS NULL OR (cache_projection_digest IS NOT NULL AND isfinite(cache_confirmed_at))))) NOT VALID;
CREATE FUNCTION @schema@.keep_canonical_session_cache_checkpoint() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN
  IF OLD.canonical_event_id IS NOT NULL THEN
   RAISE EXCEPTION 'canonical session cache event is retained' USING ERRCODE='23514';
  END IF;
  RETURN OLD;
 END IF;
 IF (OLD.canonical_event_id IS NOT NULL AND
   (NEW.canonical_event_id,NEW.canonical_event_digest) IS DISTINCT FROM (OLD.canonical_event_id,OLD.canonical_event_digest)) OR
  (OLD.cache_projection_digest IS NOT NULL AND NEW.cache_projection_digest IS DISTINCT FROM OLD.cache_projection_digest) OR
  (OLD.cache_confirmed_at IS NOT NULL AND NEW.cache_confirmed_at IS DISTINCT FROM OLD.cache_confirmed_at) OR
  ((OLD.canonical_event_id IS NOT NULL OR NEW.canonical_event_id IS NOT NULL) AND
   (NEW.tenant_id,NEW.command_id,NEW.purpose,NEW.user_id,NEW.session_id,NEW.before_version,NEW.after_version,NEW.binding_digest,NEW.record_digest)
    IS DISTINCT FROM (OLD.tenant_id,OLD.command_id,OLD.purpose,OLD.user_id,OLD.session_id,OLD.before_version,OLD.after_version,OLD.binding_digest,OLD.record_digest)) THEN
  RAISE EXCEPTION 'canonical session cache checkpoint is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER canonical_session_cache_checkpoint_guard BEFORE UPDATE OR DELETE ON @schema@.session_revocations
 FOR EACH ROW EXECUTE FUNCTION @schema@.keep_canonical_session_cache_checkpoint();`
