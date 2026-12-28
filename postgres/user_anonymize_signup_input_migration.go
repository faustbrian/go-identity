package postgres

import (
	"context"
	"encoding/hex"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeSignupInputMigrationSource permits the exact committed password
// signup input transition. Base must retain the published shared request-key
// disposition expansion, validation and password-change input transition.
// Apply before enabling disposal and retain this forward-only history after
// disabling it. The nullable recovery proof and write-time shape check do not
// rewrite retained inputs, scan existing mappings or change an installed step.
//
// The step appends the signup route exclusion to the installed request
// preparation guard, so it composes with the other input dispositions in any
// order. A database that installed the original step records it as
// UserAnonymizeSignupInputLegacyStep; this step refuses to run over it.
type UserAnonymizeSignupInputMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load appends one bounded-lock migration to verified predecessor history.
func (s UserAnonymizeSignupInputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_signup_input_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	phases := []struct{ name, sql string }{
		{"identity_scim_standalone_preparation_disposition", scimStandalonePreparationDispositionSQL},
		{"identity_scim_standalone_preparation_validate", scimStandalonePreparationValidationSQL},
		{"identity_password_change_input_disposition", passwordChangeInputDispositionSQL},
	}
	var previous migrations.Version
	matched := 0
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version {
			return nil, invalid
		}
		previous = step.Version()
		for i, phase := range phases {
			if step.Name() != phase.name {
				continue
			}
			expected, err := migrations.NewMigration(step.Version(), phase.name, migrations.TransactionModeDefault, phase.sql, "")
			if err != nil || step != expected || matched != i {
				return nil, invalid
			}
			matched++
		}
	}
	if matched != len(phases) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !signupInputComposingPiecesFound() {
		return nil, identity.UnavailableError{}
	}
	step, err := migrations.NewMigration(s.Version, signupInputComposingName, migrations.TransactionModeDefault, signupInputComposingSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

// Split only signup updates from the shared SCIM guard. Existing insert,
// password-change, delete and truncate guards remain installed unchanged.
var signupInputDispositionSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity.request_key_mappings IN ACCESS EXCLUSIVE MODE;
DO $identity_signup_input$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='identity.request_key_mappings'::pg_catalog.regclass AND contype='c' AND convalidated
  AND conname='identity_request_preparation_disposition_shape') THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='request preparation disposition guard is not validated';
 END IF;
END
$identity_signup_input$;

ALTER TABLE identity.request_key_mappings
 ADD COLUMN signup_input_recovery_ciphertext bytea,
 ADD CONSTRAINT identity_signup_input_recovery_shape CHECK (
  signup_input_recovery_ciphertext IS NULL OR (
   route_id='` + signupOutputPurpose + `' AND method='POST'
   AND request_preparation_identity IS NOT NULL
   AND request_preparation_identity=decode('` + hex.EncodeToString(signupInputPreparationIdentity[:]) + `','hex')
   AND request_preparation_erased_by IS NOT NULL
   AND request_preparation_ciphertext IS NULL
   AND octet_length(signup_input_recovery_ciphertext) BETWEEN 1 AND 4096)) NOT VALID;

CREATE FUNCTION identity.guard_signup_input_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF (OLD.method='POST' AND OLD.route_id='` + signupOutputPurpose + `'
  AND OLD.request_preparation_identity=decode('` + hex.EncodeToString(signupInputPreparationIdentity[:]) + `','hex')
  AND OLD.request_preparation_ciphertext IS NOT NULL AND OLD.request_preparation_erased_by IS NULL
  AND NEW.request_preparation_erased_by IS NOT NULL AND NEW.request_preparation_ciphertext IS NULL
  AND OLD.signup_input_recovery_ciphertext IS NULL AND NEW.signup_input_recovery_ciphertext IS NOT NULL
  AND octet_length(NEW.signup_input_recovery_ciphertext) BETWEEN 1 AND 4096
  AND ROW(NEW.namespace,NEW.tenant_id,NEW.actor_id,NEW.actor_kind,NEW.method,NEW.route_id,NEW.key_digest,
   NEW.command_id,NEW.fingerprint,NEW.fingerprint_key_version,NEW.safe_fields,NEW.created_at,NEW.request_preparation_identity)
  IS NOT DISTINCT FROM ROW(OLD.namespace,OLD.tenant_id,OLD.actor_id,OLD.actor_kind,OLD.method,OLD.route_id,OLD.key_digest,
   OLD.command_id,OLD.fingerprint,OLD.fingerprint_key_version,OLD.safe_fields,OLD.created_at,OLD.request_preparation_identity)) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='immutable request correlation';
 END IF;
 PERFORM 1 FROM identity.registration_bindings b
 JOIN identity.commands c USING(tenant_id,purpose,command_id)
 JOIN identity.user_anonymize_cascades a ON (a.tenant_id,a.user_id)=(b.tenant_id,b.user_id)
 JOIN identity.user_anonymize_consumers n ON (n.tenant_id,n.cascade_id,n.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(b.tenant_id,b.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 WHERE (b.tenant_id,b.purpose,b.command_id)=(OLD.tenant_id,OLD.route_id,OLD.command_id)
 AND c.state='committed' AND c.terminal_class='committed'
 AND a.command_key=NEW.request_preparation_erased_by AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `'
 AND n.consumer_id='` + passwordOutputConsumer + `' AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version AND NOT u.legal_hold
 FOR SHARE OF b,c,a,n,u,o;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='request input disposition requires current admission';
 END IF;
 RETURN NEW;
END;
$$;

DROP TRIGGER request_key_mapping_preparation_guard ON identity.request_key_mappings;
CREATE TRIGGER request_key_mapping_preparation_guard BEFORE UPDATE ON identity.request_key_mappings
 FOR EACH ROW WHEN (OLD.route_id NOT IN ('` + passwordChangeOutputPurpose + `','` + signupOutputPurpose + `'))
 EXECUTE FUNCTION identity.scim_standalone_preparation_guard();
CREATE TRIGGER request_key_mapping_signup_guard BEFORE UPDATE ON identity.request_key_mappings
 FOR EACH ROW WHEN (OLD.route_id='` + signupOutputPurpose + `') EXECUTE FUNCTION identity.guard_signup_input_disposition();`
