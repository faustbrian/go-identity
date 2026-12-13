package mfapostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeContinuationScopeMigrationSource expands native continuation
// history to retain an immutable disposal marker instead of personal scope.
// Install both steps before selecting the eraser. The index build is online and
// must run with a finite operator deadline outside a transaction. An invalid
// interrupted index is not readiness: inspect/remove that index before retry.
// Deploy compatible historical readers before erasing material. Keep this
// forward schema on rollback; erased material cannot be reconstructed.
type UserAnonymizeContinuationScopeMigrationSource struct {
	Base         migrations.Source
	Version      migrations.Version
	IndexVersion migrations.Version
}

// Load appends metadata-only expansion and a separate concurrent index build.
// Neither step erases or backfills existing continuations.
func (s UserAnonymizeContinuationScopeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.IndexVersion <= s.Version || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	history, err := (ContinuationMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_mfa_continuation_scope_erasure", migrations.TransactionModeDefault, continuationScopeErasureSQL, "")
	if err != nil {
		return nil, err
	}
	index, err := migrations.NewMigration(s.IndexVersion, "identity_mfa_continuation_scope_erasure_index", migrations.TransactionModeNone, continuationScopeErasureIndexSQL, "")
	if err != nil {
		return nil, err
	}
	history[len(history)-1] = expand
	return append(history, index), nil
}

const continuationScopeErasureIndexSQL = `CREATE INDEX CONCURRENTLY mfa_continuation_scope_by_user
 ON identity_mfa.continuations(tenant_id,user_id,continuation_id) WHERE original_scope IS NOT NULL`

const continuationScopeErasureSQL = `SET LOCAL lock_timeout='5s';
DO $precondition$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
  WHERE attrelid='identity_mfa.continuations'::regclass AND attname='original_scope'
  AND attnum>0 AND NOT attisdropped AND attnotnull AND atttypid='bytea'::regtype) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_continuation_scope_erasure_predecessor',MESSAGE='native non-null continuation scope history required';
 END IF;
END
$precondition$;
ALTER TABLE identity_mfa.continuations
 ALTER COLUMN original_scope DROP NOT NULL,
 ADD COLUMN scope_erased_cascade_id text COLLATE "C",
 ADD COLUMN scope_erased_generation identity.version,
 ADD COLUMN scope_erased_primary_digest bytea;

CREATE FUNCTION identity_mfa.continuation_scope_erasure_guard_v1() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
 IF TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_continuation_scope_erasure_guard',MESSAGE='retained continuation history cannot be truncated';
 END IF;
 IF TG_OP='DELETE' THEN
  IF OLD.original_scope IS NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_continuation_scope_erasure_guard',MESSAGE='disposed continuation history cannot be removed';
  END IF;
  RETURN OLD;
 END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.original_scope IS NULL THEN
   IF NEW IS DISTINCT FROM OLD THEN
    RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_continuation_scope_erasure_guard',MESSAGE='disposed continuation history is immutable';
   END IF;
   RETURN NEW;
  END IF;
 END IF;
 IF NEW.original_scope IS NOT NULL THEN
  IF num_nonnulls(NEW.scope_erased_cascade_id,NEW.scope_erased_generation,NEW.scope_erased_primary_digest)<>0 THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_continuation_scope_erasure_guard',MESSAGE='live continuation cannot carry a disposal marker';
  END IF;
  RETURN NEW;
 END IF;
 IF TG_OP<>'UPDATE' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_continuation_scope_erasure_guard',MESSAGE='disposal requires retained original custody';
 END IF;
 IF (NEW.scope_erased_cascade_id ~ '^[A-Za-z0-9_-]{22}$' AND NEW.scope_erased_generation IS NOT NULL
  AND CASE WHEN OLD.origin_purpose IN('identity.password.signin','identity.username.signin','identity.phone.password-signin')
    THEN octet_length(NEW.scope_erased_primary_digest)=32 AND NEW.scope_erased_primary_digest<>decode(repeat('00',32),'hex')
    ELSE NEW.scope_erased_primary_digest IS NULL END) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_continuation_scope_erasure_guard',MESSAGE='invalid continuation disposal marker';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['original_scope','scope_erased_cascade_id','scope_erased_generation','scope_erased_primary_digest'])
  IS DISTINCT FROM
  (to_jsonb(OLD)-ARRAY['original_scope','scope_erased_cascade_id','scope_erased_generation','scope_erased_primary_digest']) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_continuation_scope_erasure_guard',MESSAGE='continuation disposal must retain original history';
 END IF;
 RETURN NEW;
END
$body$;
REVOKE ALL ON FUNCTION identity_mfa.continuation_scope_erasure_guard_v1() FROM PUBLIC;
CREATE TRIGGER mfa_continuation_scope_erasure_guard BEFORE INSERT OR UPDATE OR DELETE ON identity_mfa.continuations
 FOR EACH ROW EXECUTE FUNCTION identity_mfa.continuation_scope_erasure_guard_v1();
CREATE TRIGGER mfa_continuation_scope_erasure_no_truncate BEFORE TRUNCATE ON identity_mfa.continuations
 FOR EACH STATEMENT EXECUTE FUNCTION identity_mfa.continuation_scope_erasure_guard_v1();`
