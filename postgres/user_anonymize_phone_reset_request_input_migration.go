package postgres

import (
	"context"
	"encoding/hex"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePhoneResetRequestInputMigrationSource permits input-only
// disposition of an exact committed native keyed phone reset request. Install
// after the validated shared request-key disposition, password-change input and
// signup input histories, and Capability's original phone grant and origin-index
// histories. The installed sibling guards remain intact. This forward-only
// metadata change adds no columns, scans no stored inputs and erases no data.
type UserAnonymizePhoneResetRequestInputMigrationSource struct {
	Version migrations.Version
}

// Load supplies one bounded-lock guard extension without rewriting history.
func (s UserAnonymizePhoneResetRequestInputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_phone_reset_request_input_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_phone_reset_request_input_disposition", migrations.TransactionModeDefault, phoneResetRequestInputDispositionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

var phoneResetRequestInputDispositionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE identity.request_key_mappings IN ACCESS EXCLUSIVE MODE;
DO $identity_phone_reset_request_input_prerequisites$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='identity.request_key_mappings'::pg_catalog.regclass AND contype='c' AND convalidated
  AND conname='identity_request_preparation_disposition_shape') THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='request preparation disposition guard must be validated';
 END IF;
 IF (SELECT count(*) FROM (VALUES
  ('identity.request_key_mappings','request_key_mapping_immutable',42,'identity.request_key_immutable()',false),
  ('identity.request_key_mappings','request_key_mapping_preparation_insert_guard',7,'identity.scim_standalone_preparation_guard()',false),
  ('identity.request_key_mappings','request_key_mapping_preparation_guard',19,'identity.scim_standalone_preparation_guard()',true),
  ('identity.request_key_mappings','request_key_mapping_password_change_guard',19,'identity.guard_password_change_input_disposition()',true),
  ('identity.request_key_mappings','request_key_mapping_signup_guard',19,'identity.guard_signup_input_disposition()',true),
  ('identity.request_key_namespaces','request_key_namespace_immutable',58,'identity.request_key_immutable()',false)
 ) AS expected(relation_name,trigger_name,trigger_type,function_name,qualified)
 JOIN pg_catalog.pg_trigger t ON t.tgrelid=pg_catalog.to_regclass(expected.relation_name) AND t.tgname=expected.trigger_name
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 WHERE NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=expected.trigger_type
 AND t.tgconstraint=0 AND t.tgnargs=0 AND t.tgattr::text=''
 AND t.tgfoid=pg_catalog.to_regprocedure(expected.function_name)
 AND (t.tgqual IS NOT NULL)=expected.qualified
 AND p.proowner=c.relowner AND NOT p.prosecdef AND p.prorettype='pg_catalog.trigger'::pg_catalog.regtype)<>6 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='original request-key input guards must be installed';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indexrelid=pg_catalog.to_regclass('public.capability_identity_one_use_phone_password_reset_origin_idx')
  AND i.indrelid=pg_catalog.to_regclass('public.capability_identity_one_use') AND i.indisvalid AND i.indisready AND i.indislive) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='native phone reset origin index must be installed';
 END IF;
END
$identity_phone_reset_request_input_prerequisites$;

CREATE FUNCTION identity.guard_phone_reset_request_input_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
 admitted_user text;
 original_fingerprint bytea;
 original_generation numeric;
 origin record;
 origins integer := 0;
 prior_mapping identity.request_key_mappings%ROWTYPE;
 next_mapping identity.request_key_mappings%ROWTYPE;
BEGIN
 IF (OLD.actor_kind='service-account' AND OLD.method='POST' AND OLD.route_id='` + phoneResetRequestOutputPurpose + `'
  AND OLD.request_preparation_identity=decode('` + hex.EncodeToString(phoneResetRequestInputIdentity[:]) + `','hex')
  AND OLD.request_preparation_ciphertext IS NOT NULL AND octet_length(OLD.request_preparation_ciphertext) BETWEEN 1 AND 1048576
  AND OLD.request_preparation_erased_by IS NULL AND NEW.request_preparation_erased_by IS NOT NULL
  AND NEW.request_preparation_ciphertext IS NULL) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_phone_reset_request_input_disposition_guard', MESSAGE='immutable request correlation';
 END IF;
 -- Compare every other typed column without serializing the encrypted input.
 prior_mapping := OLD;
 next_mapping := NEW;
 prior_mapping.request_preparation_ciphertext := NULL;
 next_mapping.request_preparation_ciphertext := NULL;
 prior_mapping.request_preparation_erased_by := NULL;
 next_mapping.request_preparation_erased_by := NULL;
 IF prior_mapping IS DISTINCT FROM next_mapping THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_phone_reset_request_input_disposition_guard', MESSAGE='immutable request correlation';
 END IF;
 -- Request replay takes the claim before the command. Read retained claim
 -- custody without reversing that order from the already locked mapping.
 SELECT a.user_id,k.fingerprint,c.generation INTO admitted_user,original_fingerprint,original_generation
 FROM identity.commands c
 JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=c.tenant_id AND a.command_key=NEW.request_preparation_erased_by
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 WHERE (c.tenant_id,c.purpose,c.command_id)=(OLD.tenant_id,OLD.route_id,OLD.command_id)
 AND c.state='committed' AND c.terminal_class='committed' AND c.command_plan IS NOT NULL
 AND c.preparation_profile=2 AND c.preparation_started_generation IS NOT NULL AND NOT k.retired
 AND a.operation='identity.user.anonymize' AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `'
 AND m.consumer_id='` + passwordOutputConsumer + `' AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version AND NOT u.legal_hold
 FOR SHARE OF c,a,m,u,o;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_phone_reset_request_input_disposition_guard', MESSAGE='phone reset request input disposition requires current admission';
 END IF;
 FOR origin IN SELECT g.origin_fingerprint,g.origin_generation
  FROM public.capability_identity_one_use g
  WHERE g.tenant_id=OLD.tenant_id AND g.subject_id=admitted_user
  AND g.purpose='identity.phone.password-reset-complete' AND g.subject_id IS NOT NULL AND g.origin_command_id IS NOT NULL
  AND g.origin_command_id=rtrim(translate(encode(OLD.command_id,'base64'),'+/','-_'),'=')
  LIMIT 2 FOR SHARE OF g
 LOOP
  origins := origins+1;
  IF origins<>1 OR origin.origin_fingerprint IS DISTINCT FROM original_fingerprint
   OR origin.origin_generation IS DISTINCT FROM original_generation THEN
   RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_phone_reset_request_input_disposition_guard', MESSAGE='phone reset request input disposition requires unambiguous original issuance';
  END IF;
 END LOOP;
 IF origins<>1 THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_phone_reset_request_input_disposition_guard', MESSAGE='phone reset request input disposition requires original issuance';
 END IF;
 RETURN NEW;
END;
$$;
` + phoneResetRequestInputTriggerSQL

// Preserve the installed SCIM predicate and every sibling trigger, rather than
// reconstructing their independently installed route and custody exceptions.
const phoneResetRequestInputTriggerSQL = `
DO $identity_phone_reset_request_input$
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
 EXECUTE header || ' WHEN ((' || predicate || ') AND OLD.route_id<>''` + phoneResetRequestOutputPurpose + `'')' || execution_clause;
END
$identity_phone_reset_request_input$;

CREATE TRIGGER request_key_mapping_phone_reset_request_guard BEFORE UPDATE ON identity.request_key_mappings
 FOR EACH ROW WHEN (OLD.route_id='` + phoneResetRequestOutputPurpose + `')
 EXECUTE FUNCTION identity.guard_phone_reset_request_input_disposition();`
