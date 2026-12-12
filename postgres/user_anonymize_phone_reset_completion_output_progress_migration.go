package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePhoneResetCompletionOutputProgressMigrationSource adds scheduling
// fields to the existing enrolled consumer row, then validates their shape in
// a separately committed migration. Install after the native cascade schema
// and before enabling native Password output progress. Existing admissions
// begin at the empty predecessor; no work is marked completed or acknowledged.
// Expansion takes a bounded metadata lock, adds constant defaults and no
// index. Validation scans the consumer table under PostgreSQL's validation
// lock; schedule it with an operator-owned finite budget. Old page workers may
// continue making idempotent output dispositions, but do not advance progress.
// Both migrations must commit before enabling the phone progress seam. Code
// rollback leaves these additive fields and committed progress intact; no
// destructive down migration is provided and no data backfill is required.
type UserAnonymizePhoneResetCompletionOutputProgressMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies forward-only expansion and validation without database access.
// The existing migration runner owns allocation, atomicity and retry.
func (s UserAnonymizePhoneResetCompletionOutputProgressMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_phone_reset_completion_output_progress_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	add, err := migrations.NewMigration(s.Version, "identity_phone_reset_completion_output_progress", migrations.TransactionModeDefault, phoneResetCompletionOutputProgressSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_phone_reset_completion_output_progress_validate", migrations.TransactionModeDefault, phoneResetCompletionOutputProgressValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{add, validate}, nil
}

const phoneResetCompletionOutputProgressSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.user_anonymize_consumers
 ADD COLUMN phone_reset_completion_output_after bytea NOT NULL DEFAULT ''::bytea,
 ADD COLUMN phone_reset_completion_output_exhausted boolean NOT NULL DEFAULT false,
 ADD COLUMN phone_reset_completion_output_updated_at timestamptz,
 ADD CONSTRAINT identity_phone_reset_completion_output_progress_shape CHECK (
 octet_length(phone_reset_completion_output_after) IN (0,16)
 AND ((phone_reset_completion_output_updated_at IS NULL AND phone_reset_completion_output_after=''::bytea AND NOT phone_reset_completion_output_exhausted)
  OR (phone_reset_completion_output_updated_at IS NOT NULL AND isfinite(phone_reset_completion_output_updated_at)
   AND phone_reset_completion_output_updated_at>='0001-01-01 00:00:00+00'::timestamptz
   AND phone_reset_completion_output_updated_at<'10000-01-01 00:00:00+00'::timestamptz
   AND (octet_length(phone_reset_completion_output_after)=16 OR phone_reset_completion_output_exhausted)))
 AND (consumer_id='identity/password' OR (phone_reset_completion_output_after=''::bytea
  AND NOT phone_reset_completion_output_exhausted AND phone_reset_completion_output_updated_at IS NULL))) NOT VALID;
CREATE FUNCTION identity.guard_phone_reset_completion_output_progress() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.phone_reset_completion_output_after<>''::bytea OR NEW.phone_reset_completion_output_exhausted OR NEW.phone_reset_completion_output_updated_at IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_phone_reset_completion_output_progress_guard',MESSAGE='phone password reset completion output progress requires enrolled predecessor';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.consumer_id<>'identity/password' OR NEW.consumer_id<>'identity/password'
  OR ROW(NEW.tenant_id,NEW.cascade_id,NEW.generation,NEW.ordinal,NEW.consumer_id,NEW.contract_version,NEW.contract_fingerprint)
   IS DISTINCT FROM ROW(OLD.tenant_id,OLD.cascade_id,OLD.generation,OLD.ordinal,OLD.consumer_id,OLD.contract_version,OLD.contract_fingerprint)
  OR OLD.phone_reset_completion_output_exhausted
  OR NEW.phone_reset_completion_output_after<OLD.phone_reset_completion_output_after
  OR (NEW.phone_reset_completion_output_after=OLD.phone_reset_completion_output_after AND NOT NEW.phone_reset_completion_output_exhausted)
  OR NEW.phone_reset_completion_output_updated_at IS NULL
  OR NEW.phone_reset_completion_output_updated_at<OLD.phone_reset_completion_output_updated_at THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_phone_reset_completion_output_progress_guard',MESSAGE='phone password reset completion output progress must advance monotonically';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER identity_phone_reset_completion_output_progress_insert BEFORE INSERT ON identity.user_anonymize_consumers
 FOR EACH ROW EXECUTE FUNCTION identity.guard_phone_reset_completion_output_progress();
CREATE TRIGGER identity_phone_reset_completion_output_progress_update
 BEFORE UPDATE OF phone_reset_completion_output_after,phone_reset_completion_output_exhausted,phone_reset_completion_output_updated_at ON identity.user_anonymize_consumers
 FOR EACH ROW WHEN (ROW(NEW.phone_reset_completion_output_after,NEW.phone_reset_completion_output_exhausted,NEW.phone_reset_completion_output_updated_at)
 IS DISTINCT FROM ROW(OLD.phone_reset_completion_output_after,OLD.phone_reset_completion_output_exhausted,OLD.phone_reset_completion_output_updated_at))
 EXECUTE FUNCTION identity.guard_phone_reset_completion_output_progress();`

const phoneResetCompletionOutputProgressValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.user_anonymize_consumers VALIDATE CONSTRAINT identity_phone_reset_completion_output_progress_shape;`
