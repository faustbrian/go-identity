package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// CanonicalFamilyCacheMigrationSource additively expands the original retained
// family_revocations journal with optional canonical event/projection/confirmation
// metadata. Install both separately committed phases before enabling the guard's
// CanonicalCacheCheckpoint. Existing rows remain unselected; no backfill, new
// journal, index or payload is introduced. ALTER has a five-second lock budget.
// Allocate positive unused permanent versions after the base family journal.
// Rollback disables the caller but retains this forward-only history and guards.
type CanonicalFamilyCacheMigrationSource struct {
	Schema            string
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load returns additive metadata expansion and a later constraint validation,
// with no I/O or mutation. Invalid/cancelled input yields no usable history.
func (s CanonicalFamilyCacheMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_canonical_family_cache_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Schema}.Sanitize()
	expand, err := migrations.NewMigration(s.Version, "identity_session_family_canonical_cache_checkpoint", migrations.TransactionModeDefault,
		strings.ReplaceAll(canonicalFamilyCacheExpansionSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_session_family_canonical_cache_checkpoint_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='5s'; ALTER TABLE `+schema+`.family_revocations VALIDATE CONSTRAINT canonical_family_cache_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

const canonicalFamilyCacheExpansionSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE @schema@.family_revocations
 ADD COLUMN canonical_event_id bytea,
 ADD COLUMN canonical_event_digest bytea,
 ADD COLUMN cache_projection_digest bytea,
 ADD COLUMN cache_confirmed_at timestamptz,
 ADD CONSTRAINT canonical_family_cache_shape CHECK (
  (canonical_event_id IS NULL AND canonical_event_digest IS NULL AND cache_projection_digest IS NULL AND cache_confirmed_at IS NULL) OR
  (canonical_event_id IS NOT NULL AND octet_length(canonical_event_id)=16 AND canonical_event_id<>decode(repeat('00',16),'hex') AND
   canonical_event_digest IS NOT NULL AND octet_length(canonical_event_digest)=32 AND
   (cache_projection_digest IS NULL OR (octet_length(cache_projection_digest)=32 AND cache_projection_digest<>decode(repeat('00',32),'hex'))) AND
   (cache_confirmed_at IS NULL OR (cache_projection_digest IS NOT NULL AND isfinite(cache_confirmed_at))))) NOT VALID;
CREATE FUNCTION @schema@.keep_canonical_family_cache_checkpoint() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN
  IF OLD.canonical_event_id IS NOT NULL THEN
   RAISE EXCEPTION 'canonical family cache event is retained' USING ERRCODE='23514';
  END IF;
  RETURN OLD;
 END IF;
 IF (OLD.canonical_event_id IS NOT NULL AND
   (NEW.canonical_event_id,NEW.canonical_event_digest) IS DISTINCT FROM (OLD.canonical_event_id,OLD.canonical_event_digest)) OR
  (OLD.cache_projection_digest IS NOT NULL AND NEW.cache_projection_digest IS DISTINCT FROM OLD.cache_projection_digest) OR
  (OLD.cache_confirmed_at IS NOT NULL AND NEW.cache_confirmed_at IS DISTINCT FROM OLD.cache_confirmed_at) OR
  ((OLD.canonical_event_id IS NOT NULL OR NEW.canonical_event_id IS NOT NULL) AND
   (NEW.tenant_id,NEW.command_id,NEW.purpose,NEW.user_id,NEW.family_id,NEW.before_version,NEW.after_version,NEW.binding_digest)
    IS DISTINCT FROM (OLD.tenant_id,OLD.command_id,OLD.purpose,OLD.user_id,OLD.family_id,OLD.before_version,OLD.after_version,OLD.binding_digest)) THEN
  RAISE EXCEPTION 'canonical family cache checkpoint is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER canonical_family_cache_checkpoint_guard BEFORE UPDATE OR DELETE ON @schema@.family_revocations
 FOR EACH ROW EXECUTE FUNCTION @schema@.keep_canonical_family_cache_checkpoint();`
