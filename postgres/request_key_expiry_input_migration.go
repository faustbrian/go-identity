package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// requestKeyExpiryInputRoutes returns the keyed routes whose sealed request
// input an expiry fence erases in its own transaction. Other input-holding
// routes join in their own slices.
func requestKeyExpiryInputRoutes() []string {
	return []string{"identity.admin.user-password-set"}
}

func requestKeyExpiryInputRoutesSQL() string {
	return "'" + strings.Join(requestKeyExpiryInputRoutes(), "','") + "'"
}

// The route list doubled for a literal inside the dynamic EXECUTE string.
func requestKeyExpiryInputRoutesQuotedSQL() string {
	return "''" + strings.Join(requestKeyExpiryInputRoutes(), "'',''") + "''"
}

// RequestKeyExpiryInputMigrationSource lets an expiry fence erase the sealed
// request input of a mapping whose command can never start. The update must
// keep every other column, set request_preparation_erased_by to the first 16
// bytes of the claim's request_key_expiry_fingerprint, and find no commands
// row. Install after RequestKeyExpiryMigrationSource and
// UserAnonymizePasswordChangeInputMigrationSource, which splits the shared
// request preparation guard into insert and route-qualified update triggers.
// Installed sibling guards and the shared predicate are preserved. This forward-only metadata change adds no
// columns, scans no stored inputs and erases no data.
type RequestKeyExpiryInputMigrationSource struct {
	Version migrations.Version
}

// Load supplies one bounded-lock guard extension without rewriting history.
func (s RequestKeyExpiryInputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "request_key_expiry_input_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_request_key_expiry_input_disposition", migrations.TransactionModeDefault, requestKeyExpiryInputSQL(), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

// requestKeyExpiryInputGuardSource is the guard function body; readiness
// compares the installed prosrc with it.
func requestKeyExpiryInputGuardSource() string {
	return `
DECLARE
 prior_mapping identity.request_key_mappings%ROWTYPE;
 next_mapping identity.request_key_mappings%ROWTYPE;
BEGIN
 IF (OLD.route_id IN (` + requestKeyExpiryInputRoutesSQL() + `) AND OLD.request_preparation_identity IS NOT NULL
  AND OLD.request_preparation_ciphertext IS NOT NULL AND OLD.request_preparation_erased_by IS NULL
  AND NEW.request_preparation_ciphertext IS NULL AND NEW.request_preparation_erased_by IS NOT NULL) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_request_key_expiry_input_guard', MESSAGE='immutable request correlation';
 END IF;
 -- Compare every other typed column without serializing the encrypted input.
 prior_mapping := OLD;
 next_mapping := NEW;
 prior_mapping.request_preparation_ciphertext := NULL;
 next_mapping.request_preparation_ciphertext := NULL;
 prior_mapping.request_preparation_erased_by := NULL;
 next_mapping.request_preparation_erased_by := NULL;
 IF prior_mapping IS DISTINCT FROM next_mapping THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_request_key_expiry_input_guard', MESSAGE='immutable request correlation';
 END IF;
 -- Only the committed expiry fence for this exact ID, which no command
 -- row can follow, admits the erasure.
 PERFORM 1 FROM identity.identity_command_id_claims k
 WHERE k.command_id=OLD.command_id AND k.retired AND k.request_key_expiry_fingerprint IS NOT NULL
 AND substring(k.request_key_expiry_fingerprint FROM 1 FOR 16)=NEW.request_preparation_erased_by
 AND NOT EXISTS (SELECT 1 FROM identity.commands j WHERE (j.tenant_id,j.purpose,j.command_id)=(OLD.tenant_id,OLD.route_id,OLD.command_id))
 FOR SHARE OF k;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_request_key_expiry_input_guard', MESSAGE='expired input disposition requires its expiry fence';
 END IF;
 RETURN NEW;
END;
`
}

func requestKeyExpiryInputSQL() string {
	return `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE identity.identity_command_id_claims,identity.request_key_mappings IN ACCESS EXCLUSIVE MODE;
DO $identity_request_key_expiry_input_prerequisites$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='identity.request_key_mappings'::pg_catalog.regclass AND contype='c' AND convalidated
  AND conname='identity_request_preparation_disposition_shape') THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='request preparation disposition guard must be validated';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
  WHERE attrelid='identity.identity_command_id_claims'::pg_catalog.regclass AND attname='request_key_expiry_fingerprint' AND NOT attisdropped) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='request-key expiry must be installed';
 END IF;
END
$identity_request_key_expiry_input_prerequisites$;

CREATE FUNCTION identity.guard_request_key_expiry_input_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$` + requestKeyExpiryInputGuardSource() + `$guard$;

-- Preserve the installed shared predicate and every sibling trigger.
DO $identity_request_key_expiry_input$
DECLARE
 definition text;
 header text;
 predicate text;
 when_at integer;
 execution_clause constant text := ' EXECUTE FUNCTION identity.scim_standalone_preparation_guard()';
BEGIN
 SELECT pg_catalog.pg_get_triggerdef(t.oid) INTO definition
 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid='identity.request_key_mappings'::pg_catalog.regclass AND t.tgname='request_key_mapping_preparation_guard';
 IF definition IS NULL OR right(definition,length(execution_clause))<>execution_clause THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unsupported installed request preparation guard';
 END IF;
 header := left(definition,length(definition)-length(execution_clause));
 when_at := strpos(header,' WHEN (');
 IF when_at=0 OR right(header,1)<>')' THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unsupported installed request preparation predicate';
 END IF;
 predicate := substring(header FROM when_at+7 FOR length(header)-when_at-7);
 header := left(header,when_at-1);
 EXECUTE 'DROP TRIGGER request_key_mapping_preparation_guard ON identity.request_key_mappings';
 EXECUTE header || ' WHEN ((' || predicate || ') AND OLD.route_id NOT IN (` + requestKeyExpiryInputRoutesQuotedSQL() + `))' || execution_clause;
END
$identity_request_key_expiry_input$;

CREATE TRIGGER request_key_mapping_expiry_input_guard BEFORE UPDATE ON identity.request_key_mappings
 FOR EACH ROW WHEN (OLD.route_id IN (` + requestKeyExpiryInputRoutesSQL() + `))
 EXECUTE FUNCTION identity.guard_request_key_expiry_input_disposition();`
}
