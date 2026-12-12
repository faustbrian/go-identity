package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePasswordResetCompletionOutputProgressMigrationSource adds scheduling
// fields to the existing enrolled consumer row, then validates their shape in
// a separately committed migration. Install after the native cascade schema
// and before enabling native Password output progress. Existing admissions
// begin at the empty predecessor; no work is marked completed or acknowledged.
// Expansion takes a bounded metadata lock, adds constant defaults and no
// index. Validation scans the consumer table under PostgreSQL's validation
// lock; schedule it with an operator-owned finite budget. Old page workers may
// continue making idempotent output dispositions, but do not advance progress.
type UserAnonymizePasswordResetCompletionOutputProgressMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies forward-only expansion and validation without database access.
// The existing migration runner owns allocation, atomicity and retry.
func (s UserAnonymizePasswordResetCompletionOutputProgressMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_password_reset_completion_output_progress_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	add, err := migrations.NewMigration(s.Version, "identity_password_reset_completion_output_progress", migrations.TransactionModeDefault, passwordResetCompletionOutputProgressSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_password_reset_completion_output_progress_validate", migrations.TransactionModeDefault, passwordResetCompletionOutputProgressValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{add, validate}, nil
}

const passwordResetCompletionOutputProgressSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.user_anonymize_consumers
 ADD COLUMN password_reset_completion_output_after bytea NOT NULL DEFAULT ''::bytea,
 ADD COLUMN password_reset_completion_output_exhausted boolean NOT NULL DEFAULT false,
 ADD COLUMN password_reset_completion_output_updated_at timestamptz,
 ADD CONSTRAINT identity_password_reset_completion_output_progress_shape CHECK (
 octet_length(password_reset_completion_output_after) IN (0,16)
 AND ((password_reset_completion_output_updated_at IS NULL AND password_reset_completion_output_after=''::bytea AND NOT password_reset_completion_output_exhausted)
  OR (password_reset_completion_output_updated_at IS NOT NULL AND isfinite(password_reset_completion_output_updated_at)
   AND password_reset_completion_output_updated_at>='0001-01-01 00:00:00+00'::timestamptz
   AND password_reset_completion_output_updated_at<'10000-01-01 00:00:00+00'::timestamptz
   AND (octet_length(password_reset_completion_output_after)=16 OR password_reset_completion_output_exhausted)))
 AND (consumer_id='identity/password' OR (password_reset_completion_output_after=''::bytea
  AND NOT password_reset_completion_output_exhausted AND password_reset_completion_output_updated_at IS NULL))) NOT VALID;
CREATE FUNCTION identity.guard_password_reset_completion_output_progress() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.password_reset_completion_output_after<>''::bytea OR NEW.password_reset_completion_output_exhausted OR NEW.password_reset_completion_output_updated_at IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_password_reset_completion_output_progress_guard',MESSAGE='email password reset completion output progress requires enrolled predecessor';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.consumer_id<>'identity/password' OR NEW.consumer_id<>'identity/password'
  OR ROW(NEW.tenant_id,NEW.cascade_id,NEW.generation,NEW.ordinal,NEW.consumer_id,NEW.contract_version,NEW.contract_fingerprint)
   IS DISTINCT FROM ROW(OLD.tenant_id,OLD.cascade_id,OLD.generation,OLD.ordinal,OLD.consumer_id,OLD.contract_version,OLD.contract_fingerprint)
  OR OLD.password_reset_completion_output_exhausted
  OR NEW.password_reset_completion_output_after<OLD.password_reset_completion_output_after
  OR (NEW.password_reset_completion_output_after=OLD.password_reset_completion_output_after AND NOT NEW.password_reset_completion_output_exhausted)
  OR NEW.password_reset_completion_output_updated_at IS NULL
  OR NEW.password_reset_completion_output_updated_at<OLD.password_reset_completion_output_updated_at THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_password_reset_completion_output_progress_guard',MESSAGE='email password reset completion output progress must advance monotonically';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER identity_password_reset_completion_output_progress_insert BEFORE INSERT ON identity.user_anonymize_consumers
 FOR EACH ROW EXECUTE FUNCTION identity.guard_password_reset_completion_output_progress();
CREATE TRIGGER identity_password_reset_completion_output_progress_update
 BEFORE UPDATE OF password_reset_completion_output_after,password_reset_completion_output_exhausted,password_reset_completion_output_updated_at ON identity.user_anonymize_consumers
 FOR EACH ROW WHEN (ROW(NEW.password_reset_completion_output_after,NEW.password_reset_completion_output_exhausted,NEW.password_reset_completion_output_updated_at)
 IS DISTINCT FROM ROW(OLD.password_reset_completion_output_after,OLD.password_reset_completion_output_exhausted,OLD.password_reset_completion_output_updated_at))
 EXECUTE FUNCTION identity.guard_password_reset_completion_output_progress();`

const passwordResetCompletionOutputProgressValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.user_anonymize_consumers VALIDATE CONSTRAINT identity_password_reset_completion_output_progress_shape;`
