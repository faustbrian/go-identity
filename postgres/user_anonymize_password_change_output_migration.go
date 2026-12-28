package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePasswordChangeOutputMigrationSource permits exact disposition
// of one committed password-change output. Install after native password
// replacement, preparation/admission and UserAnonymizeSignupOutputMigrationSource
// histories. The signup transition remains independently guarded. Upgrade all
// code that reads/replays keyed change preparations before enabling erasure.
type UserAnonymizePasswordChangeOutputMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load returns a metadata-only expansion and a separately committed validation.
// Neither migration erases existing output or changes installed migration bytes.
func (s UserAnonymizePasswordChangeOutputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_password_change_output_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_password_change_output_disposition_composing", migrations.TransactionModeDefault, passwordChangeOutputComposingSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_password_change_output_disposition_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_password_change_output_disposition_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

// Keep the installed preparation function (including any selected OAuth/SSO
// profiles) and the existing signup guard. In the same metadata transaction,
// route only a new exact change marker to its additional custody guard.
const passwordChangeOutputDispositionSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands
 ADD COLUMN password_change_output_erased_cascade_id text COLLATE "C",
 ADD COLUMN password_change_output_erased_generation identity.version,
 ADD CONSTRAINT identity_password_change_output_disposition_shape CHECK (
  num_nonnulls(password_change_output_erased_cascade_id,password_change_output_erased_generation)=0
  OR (num_nonnulls(password_change_output_erased_cascade_id,password_change_output_erased_generation)=2
   AND purpose='` + passwordChangeOutputPurpose + `' AND state IS NOT NULL AND state='committed'
   AND terminal_class IS NOT NULL AND terminal_class='committed'
   AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
   AND preparation_started_generation IS NOT NULL AND command_plan IS NOT NULL
   AND preparation_profile IS NOT NULL AND preparation_profile IN (2,4))) NOT VALID;
` + passwordChangeOutputDispositionTriggerSQL

const passwordChangeOutputDispositionTriggerSQL = `
CREATE FUNCTION identity.guard_password_change_output_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_password_change_output_disposition_guard', MESSAGE='password change output disposition requires original custody';
 END IF;
 IF OLD.password_change_output_erased_cascade_id IS NOT NULL THEN
  IF NEW.password_change_output_erased_cascade_id IS DISTINCT FROM OLD.password_change_output_erased_cascade_id
   OR NEW.password_change_output_erased_generation IS DISTINCT FROM OLD.password_change_output_erased_generation
   OR NEW.preparation_ciphertext IS NOT NULL OR NEW.preparation_ciphertext_generation IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_password_change_output_disposition_guard', MESSAGE='password change output disposition is immutable';
  END IF;
  RETURN NEW;
 END IF;
 IF (OLD.purpose='` + passwordChangeOutputPurpose + `' AND OLD.state='committed' AND OLD.terminal_class='committed'
  AND OLD.preparation_profile IN (2,4) AND OLD.command_plan IS NOT NULL
  AND OLD.preparation_started_generation IS NOT NULL AND OLD.preparation_ciphertext IS NOT NULL
  AND OLD.preparation_ciphertext_generation=OLD.preparation_started_generation
  AND NEW.password_change_output_erased_cascade_id IS NOT NULL AND NEW.password_change_output_erased_generation IS NOT NULL
  AND NEW.preparation_ciphertext IS NULL AND NEW.preparation_ciphertext_generation IS NULL
  AND ROW(NEW.tenant_id,NEW.purpose,NEW.command_id,NEW.state,NEW.generation,NEW.attempt,NEW.lease_owner,NEW.lease_until,NEW.heartbeat_at,NEW.created_at,NEW.updated_at,
   NEW.preparation_profile,NEW.preparation_started_generation,NEW.command_plan,NEW.result,NEW.result_version,NEW.terminal_class,NEW.terminal_at)
  IS NOT DISTINCT FROM ROW(OLD.tenant_id,OLD.purpose,OLD.command_id,OLD.state,OLD.generation,OLD.attempt,OLD.lease_owner,OLD.lease_until,OLD.heartbeat_at,OLD.created_at,OLD.updated_at,
   OLD.preparation_profile,OLD.preparation_started_generation,OLD.command_plan,OLD.result,OLD.result_version,OLD.terminal_class,OLD.terminal_at)) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_password_change_output_disposition_guard', MESSAGE='password change output disposition is not an exact terminal transition';
 END IF;
 PERFORM 1 FROM identity_password.replacements r
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=r.tenant_id AND a.user_id=r.user_id
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(r.tenant_id,r.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 WHERE (r.tenant_id,r.purpose,r.command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id)
 AND a.tenant_id=OLD.tenant_id AND a.cascade_id=NEW.password_change_output_erased_cascade_id AND a.generation=NEW.password_change_output_erased_generation
 AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='` + passwordOutputConsumer + `'
 AND o.state='committed' AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version AND NOT u.legal_hold
 FOR SHARE OF r,a,m,u;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_password_change_output_disposition_guard', MESSAGE='password change output disposition requires current admission';
 END IF;
 RETURN NEW;
END;
$$;

CREATE TRIGGER identity_password_change_output_disposition_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW WHEN (NEW.password_change_output_erased_cascade_id IS NOT NULL OR NEW.password_change_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_password_change_output_disposition();
CREATE TRIGGER identity_password_change_output_disposition_update BEFORE UPDATE OF password_change_output_erased_cascade_id,password_change_output_erased_generation,
 preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext ON identity.commands
 FOR EACH ROW WHEN (OLD.password_change_output_erased_cascade_id IS NOT NULL OR OLD.password_change_output_erased_generation IS NOT NULL
  OR NEW.password_change_output_erased_cascade_id IS NOT NULL OR NEW.password_change_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_password_change_output_disposition();

DROP TRIGGER identity_command_preparation_immutable ON identity.commands;
CREATE TRIGGER identity_command_preparation_immutable BEFORE UPDATE OF preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext ON identity.commands
 FOR EACH ROW WHEN (NOT (
  (OLD.purpose='` + signupOutputPurpose + `' AND OLD.signup_output_erased_cascade_id IS NULL
   AND NEW.signup_output_erased_cascade_id IS NOT NULL AND NEW.signup_output_erased_generation IS NOT NULL)
  OR (OLD.purpose='` + passwordChangeOutputPurpose + `' AND OLD.password_change_output_erased_cascade_id IS NULL
   AND NEW.password_change_output_erased_cascade_id IS NOT NULL AND NEW.password_change_output_erased_generation IS NOT NULL)))
 EXECUTE FUNCTION identity.guard_command_preparation();
`
