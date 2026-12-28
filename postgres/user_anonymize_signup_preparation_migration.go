package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeSignupOutputMigrationSource permits one exact post-commit
// password signup output disposition. Apply after command preparation,
// password registration and anonymization admission. Install replay-aware
// binaries before enabling disposal; earlier binaries cannot recover a
// terminal preparation once its output has been erased.
type UserAnonymizeSignupOutputMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load separates the short trigger/shape expansion from validation on a
// populated journal. Existing functions and migration bytes stay unchanged.
func (s UserAnonymizeSignupOutputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_signup_output_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_signup_output_disposition_composing", migrations.TransactionModeDefault, signupOutputComposingSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_signup_output_disposition_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_signup_output_disposition_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

// Keep the deployed preparation guard, including differently selected OAuth
// and SSO policies. Only a proposed marker transition is routed to the
// additional guard, which verifies actual custody and holds. The replacement
// trigger and both checks become visible in the same migration transaction.
const signupOutputDispositionSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands
 ADD COLUMN signup_output_erased_cascade_id text COLLATE "C",
 ADD COLUMN signup_output_erased_generation identity.version,
 ADD CONSTRAINT identity_signup_output_disposition_shape CHECK (
  num_nonnulls(signup_output_erased_cascade_id,signup_output_erased_generation)=0
  OR (num_nonnulls(signup_output_erased_cascade_id,signup_output_erased_generation)=2
   AND purpose='` + signupOutputPurpose + `' AND state IS NOT NULL AND state='committed'
   AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
   AND preparation_started_generation IS NOT NULL AND command_plan IS NOT NULL
   AND preparation_profile IS NOT NULL AND preparation_profile IN (1,2,3,4))) NOT VALID;

CREATE FUNCTION identity.guard_signup_output_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_signup_output_disposition_guard', MESSAGE='signup output disposition requires original custody';
 END IF;
 IF OLD.signup_output_erased_cascade_id IS NOT NULL THEN
  IF NEW.signup_output_erased_cascade_id IS DISTINCT FROM OLD.signup_output_erased_cascade_id
   OR NEW.signup_output_erased_generation IS DISTINCT FROM OLD.signup_output_erased_generation
   OR NEW.preparation_ciphertext IS NOT NULL OR NEW.preparation_ciphertext_generation IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_signup_output_disposition_guard', MESSAGE='signup output disposition is immutable';
  END IF;
  RETURN NEW;
 END IF;
 IF (OLD.purpose='` + signupOutputPurpose + `' AND OLD.state='committed' AND OLD.terminal_class='committed'
  AND OLD.preparation_profile IN (1,2,3,4) AND OLD.command_plan IS NOT NULL
  AND OLD.preparation_started_generation IS NOT NULL AND OLD.preparation_ciphertext IS NOT NULL
  AND OLD.preparation_ciphertext_generation=OLD.preparation_started_generation
  AND NEW.signup_output_erased_cascade_id IS NOT NULL AND NEW.signup_output_erased_generation IS NOT NULL
  AND NEW.preparation_ciphertext IS NULL AND NEW.preparation_ciphertext_generation IS NULL
  AND NEW.tenant_id=OLD.tenant_id AND NEW.purpose=OLD.purpose AND NEW.command_id=OLD.command_id
  AND NEW.state IS NOT DISTINCT FROM OLD.state AND NEW.generation IS NOT DISTINCT FROM OLD.generation
  AND NEW.preparation_profile IS NOT DISTINCT FROM OLD.preparation_profile
  AND NEW.preparation_started_generation IS NOT DISTINCT FROM OLD.preparation_started_generation
  AND NEW.command_plan IS NOT DISTINCT FROM OLD.command_plan AND NEW.result IS NOT DISTINCT FROM OLD.result
  AND NEW.result_version IS NOT DISTINCT FROM OLD.result_version AND NEW.terminal_class IS NOT DISTINCT FROM OLD.terminal_class
  AND NEW.terminal_at IS NOT DISTINCT FROM OLD.terminal_at AND NEW.updated_at IS NOT DISTINCT FROM OLD.updated_at) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_signup_output_disposition_guard', MESSAGE='signup output disposition is not an exact terminal transition';
 END IF;
 PERFORM 1 FROM identity.registration_bindings b
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=b.tenant_id AND a.user_id=b.user_id
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON u.tenant_id=b.tenant_id AND u.user_id=b.user_id
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 WHERE (b.tenant_id,b.purpose,b.command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id)
 AND a.tenant_id=OLD.tenant_id AND a.cascade_id=NEW.signup_output_erased_cascade_id AND a.generation=NEW.signup_output_erased_generation
 AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='` + passwordOutputConsumer + `'
 AND o.state='committed' AND u.privacy_disposition='anonymization-pending' AND NOT u.legal_hold
 FOR SHARE OF a,m,u;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_signup_output_disposition_guard', MESSAGE='signup output disposition requires current admission';
 END IF;
 RETURN NEW;
END;
$$;

CREATE TRIGGER identity_signup_output_disposition_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW WHEN (NEW.signup_output_erased_cascade_id IS NOT NULL OR NEW.signup_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_signup_output_disposition();
CREATE TRIGGER identity_signup_output_disposition_update BEFORE UPDATE OF signup_output_erased_cascade_id,signup_output_erased_generation,
 preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext ON identity.commands
 FOR EACH ROW WHEN (OLD.signup_output_erased_cascade_id IS NOT NULL OR OLD.signup_output_erased_generation IS NOT NULL
  OR NEW.signup_output_erased_cascade_id IS NOT NULL OR NEW.signup_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_signup_output_disposition();

DROP TRIGGER identity_command_preparation_immutable ON identity.commands;
CREATE TRIGGER identity_command_preparation_immutable BEFORE UPDATE OF preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext ON identity.commands
 FOR EACH ROW WHEN (NOT (OLD.purpose='` + signupOutputPurpose + `' AND OLD.signup_output_erased_cascade_id IS NULL
  AND NEW.signup_output_erased_cascade_id IS NOT NULL AND NEW.signup_output_erased_generation IS NOT NULL))
 EXECUTE FUNCTION identity.guard_command_preparation();
`
