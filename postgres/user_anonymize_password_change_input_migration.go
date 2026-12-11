package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePasswordChangeInputMigrationSource permits the exact committed
// password-change input transition. Base must retain the published shared
// request-key disposition expansion and validation, without requiring a SCIM
// service. Retain the additive schema after disabling the erasure worker.
type UserAnonymizePasswordChangeInputMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load appends one bounded-lock migration without altering an installed step.
func (s UserAnonymizePasswordChangeInputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_input_migration"}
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
	step, err := migrations.NewMigration(s.Version, "identity_password_change_input_disposition", migrations.TransactionModeDefault, passwordChangeInputDispositionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

// Separate only the password route from the existing row guard. Insert and
// every other route keep the published SCIM guard, and the original statement
// trigger still prohibits deleting or truncating mappings.
const passwordChangeInputDispositionSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity.request_key_mappings IN ACCESS EXCLUSIVE MODE;
DO $identity_password_change_input$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='identity.request_key_mappings'::pg_catalog.regclass AND contype='c' AND convalidated
  AND conname='identity_request_preparation_disposition_shape') THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='request preparation disposition guard is not validated';
 END IF;
END
$identity_password_change_input$;

CREATE FUNCTION identity.guard_password_change_input_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF (OLD.actor_kind='user' AND OLD.method='POST' AND OLD.route_id='` + passwordChangeOutputPurpose + `'
  AND OLD.request_preparation_identity IS NOT NULL AND OLD.request_preparation_ciphertext IS NOT NULL
  AND OLD.request_preparation_erased_by IS NULL AND NEW.request_preparation_erased_by IS NOT NULL
  AND NEW.request_preparation_ciphertext IS NULL
  AND ROW(NEW.namespace,NEW.tenant_id,NEW.actor_id,NEW.actor_kind,NEW.method,NEW.route_id,NEW.key_digest,
   NEW.command_id,NEW.fingerprint,NEW.fingerprint_key_version,NEW.safe_fields,NEW.created_at,NEW.request_preparation_identity)
  IS NOT DISTINCT FROM ROW(OLD.namespace,OLD.tenant_id,OLD.actor_id,OLD.actor_kind,OLD.method,OLD.route_id,OLD.key_digest,
   OLD.command_id,OLD.fingerprint,OLD.fingerprint_key_version,OLD.safe_fields,OLD.created_at,OLD.request_preparation_identity)) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='immutable request correlation';
 END IF;
 PERFORM 1 FROM identity_password.replacements r
 JOIN identity.commands c USING(tenant_id,purpose,command_id)
 JOIN identity.user_anonymize_cascades a ON (a.tenant_id,a.user_id)=(r.tenant_id,r.user_id)
 JOIN identity.user_anonymize_consumers n ON (n.tenant_id,n.cascade_id,n.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(r.tenant_id,r.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 WHERE (r.tenant_id,r.purpose,r.command_id,r.user_id)=(OLD.tenant_id,OLD.route_id,OLD.command_id,OLD.actor_id)
 AND c.state='committed' AND c.terminal_class='committed'
 AND a.command_key=NEW.request_preparation_erased_by AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `'
 AND n.consumer_id='` + passwordOutputConsumer + `' AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version AND NOT u.legal_hold
 FOR SHARE OF r,c,a,n,u,o;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='request input disposition requires current admission';
 END IF;
 RETURN NEW;
END;
$$;

DROP TRIGGER request_key_mapping_preparation_guard ON identity.request_key_mappings;
CREATE TRIGGER request_key_mapping_preparation_insert_guard BEFORE INSERT ON identity.request_key_mappings
 FOR EACH ROW EXECUTE FUNCTION identity.scim_standalone_preparation_guard();
CREATE TRIGGER request_key_mapping_preparation_guard BEFORE UPDATE ON identity.request_key_mappings
 FOR EACH ROW WHEN (OLD.route_id<>'` + passwordChangeOutputPurpose + `') EXECUTE FUNCTION identity.scim_standalone_preparation_guard();
CREATE TRIGGER request_key_mapping_password_change_guard BEFORE UPDATE ON identity.request_key_mappings
 FOR EACH ROW WHEN (OLD.route_id='` + passwordChangeOutputPurpose + `') EXECUTE FUNCTION identity.guard_password_change_input_disposition();`
