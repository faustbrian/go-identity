package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePasswordResetRequestOutputMigrationSource permits disposition of
// one committed native email-reset request's generated output. Install after
// validated signup, password-change and email-reset completion output histories,
// Capability's original issuance history and its reset delivery origin index.
// Select any optional phone-completion and preparation histories that replace
// the preparation trigger before this source. Their installed policies are
// preserved; do not install an earlier trigger replacement over this guard.
// Upgrade native replay readers before enabling disposition; retain this schema
// if the disposal worker is disabled. Neither phase disposes of existing data.
type UserAnonymizePasswordResetRequestOutputMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load returns a bounded-lock metadata expansion and separately committed
// validation. Existing migration bytes and original command custody are retained.
func (s UserAnonymizePasswordResetRequestOutputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_password_reset_request_output_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_password_reset_request_output_disposition", migrations.TransactionModeDefault, passwordResetRequestOutputDispositionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_password_reset_request_output_disposition_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_password_reset_request_output_disposition_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

const passwordResetRequestOutputDispositionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
ALTER TABLE identity.commands
 ADD COLUMN password_reset_request_output_erased_cascade_id text COLLATE "C",
 ADD COLUMN password_reset_request_output_erased_generation identity.version,
 ADD CONSTRAINT identity_password_reset_request_output_disposition_shape CHECK (
  num_nonnulls(password_reset_request_output_erased_cascade_id,password_reset_request_output_erased_generation)=0
  OR (num_nonnulls(password_reset_request_output_erased_cascade_id,password_reset_request_output_erased_generation)=2
   AND purpose='` + passwordResetRequestOutputPurpose + `' AND state IS NOT NULL AND state='committed'
   AND terminal_class IS NOT NULL AND terminal_class='committed'
   AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
   AND preparation_started_generation IS NOT NULL AND command_plan IS NOT NULL
   AND preparation_profile IS NOT NULL AND preparation_profile IN (2,4))) NOT VALID;

CREATE FUNCTION identity.guard_password_reset_request_output_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
 admitted_user text;
 original_fingerprint bytea;
 origin record;
 origins integer := 0;
BEGIN
 IF TG_OP='INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_password_reset_request_output_disposition_guard', MESSAGE='reset request output disposition requires original custody';
 END IF;
 -- Compare the whole stored row so optional declaration/claim projections and
 -- other installed disposition markers cannot change in the same transition.
 IF (to_jsonb(NEW)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
   'password_reset_request_output_erased_cascade_id','password_reset_request_output_erased_generation'])
  IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
   'password_reset_request_output_erased_cascade_id','password_reset_request_output_erased_generation']) THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_password_reset_request_output_disposition_guard', MESSAGE='reset request output disposition cannot change original custody';
 END IF;
 IF OLD.password_reset_request_output_erased_cascade_id IS NOT NULL THEN
  IF NEW.password_reset_request_output_erased_cascade_id IS DISTINCT FROM OLD.password_reset_request_output_erased_cascade_id
   OR NEW.password_reset_request_output_erased_generation IS DISTINCT FROM OLD.password_reset_request_output_erased_generation
   OR NEW.preparation_ciphertext IS NOT NULL OR NEW.preparation_ciphertext_generation IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_password_reset_request_output_disposition_guard', MESSAGE='reset request output disposition is immutable';
  END IF;
  RETURN NEW;
 END IF;
 IF (OLD.purpose='` + passwordResetRequestOutputPurpose + `' AND OLD.state='committed' AND OLD.terminal_class='committed'
  AND OLD.preparation_profile IN (2,4) AND OLD.command_plan IS NOT NULL
  AND (OLD.preparation_profile<>4 OR to_jsonb(OLD)->>'preparation_declaration' IS NOT NULL)
  AND OLD.preparation_started_generation IS NOT NULL AND OLD.preparation_ciphertext IS NOT NULL
  AND OLD.preparation_ciphertext_generation=OLD.preparation_started_generation
  AND OLD.password_reset_request_output_erased_generation IS NULL
  AND NEW.password_reset_request_output_erased_cascade_id IS NOT NULL AND NEW.password_reset_request_output_erased_generation IS NOT NULL
  AND NEW.preparation_ciphertext IS NULL AND NEW.preparation_ciphertext_generation IS NULL) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_password_reset_request_output_disposition_guard', MESSAGE='reset request output disposition is not an exact terminal transition';
 END IF;
 -- Original journal/claim links are read-only here. Keyed native replay
 -- locks claim before command, so do not lock the claim from this UPDATE.
 SELECT a.user_id,k.fingerprint INTO admitted_user,original_fingerprint
 FROM identity.user_anonymize_cascades a
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id)
 WHERE a.tenant_id=OLD.tenant_id AND a.cascade_id=NEW.password_reset_request_output_erased_cascade_id
 AND a.generation=NEW.password_reset_request_output_erased_generation
 AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='` + passwordOutputConsumer + `'
 AND NOT k.retired
 AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version AND NOT u.legal_hold
 FOR SHARE OF a,m,u;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_password_reset_request_output_disposition_guard', MESSAGE='reset request output disposition requires current admission';
 END IF;
 -- Native Issuer Apply records final Work generation and original claim
 -- fingerprint (go-capability/postgres/identity issuer.go), not preparation
 -- generation. Grant status/expiry do not change that retained ownership.
 FOR origin IN SELECT c.origin_fingerprint,c.origin_generation
  FROM public.capability_identity_one_use c
  WHERE c.tenant_id=OLD.tenant_id AND c.subject_id=admitted_user
  AND c.purpose='identity.password.reset-complete' AND c.subject_id IS NOT NULL AND c.origin_command_id IS NOT NULL
  AND c.origin_command_id=rtrim(translate(encode(OLD.command_id,'base64'),'+/','-_'),'=')
  LIMIT 2 FOR SHARE OF c
 LOOP
  origins := origins+1;
  IF origins<>1 OR origin.origin_fingerprint IS DISTINCT FROM original_fingerprint
   OR origin.origin_generation IS DISTINCT FROM OLD.generation THEN
   RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_password_reset_request_output_disposition_guard', MESSAGE='reset request output disposition requires unambiguous original issuance';
  END IF;
 END LOOP;
 IF origins<>1 THEN
  RAISE EXCEPTION USING ERRCODE='23514', CONSTRAINT='identity_password_reset_request_output_disposition_guard', MESSAGE='reset request output disposition requires original issuance';
 END IF;
 RETURN NEW;
END;
$$;

CREATE TRIGGER identity_password_reset_request_output_disposition_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW WHEN (NEW.password_reset_request_output_erased_cascade_id IS NOT NULL OR NEW.password_reset_request_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_password_reset_request_output_disposition();
CREATE TRIGGER identity_password_reset_request_output_disposition_update BEFORE UPDATE ON identity.commands
 FOR EACH ROW WHEN (OLD.password_reset_request_output_erased_cascade_id IS NOT NULL OR OLD.password_reset_request_output_erased_generation IS NOT NULL
  OR NEW.password_reset_request_output_erased_cascade_id IS NOT NULL OR NEW.password_reset_request_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_password_reset_request_output_disposition();
` + passwordResetRequestOutputPreparationTriggerSQL

// The installed trigger may include phone-completion or a later selected
// preparation policy. Preserve its deparsed predicate verbatim after verifying
// its exact function, owner, event and column set; reject unsupported histories.
const passwordResetRequestOutputPreparationTriggerSQL = `
DO $identity_reset_request_output$
DECLARE
 definition text;
 header text;
 predicate text;
 when_at integer;
 execution_clause constant text := ' EXECUTE FUNCTION identity.guard_command_preparation()';
BEGIN
 IF (SELECT count(*) FROM pg_catalog.pg_constraint
  WHERE conrelid='identity.commands'::pg_catalog.regclass AND contype='c' AND convalidated
  AND conname IN ('identity_signup_output_disposition_shape','identity_password_change_output_disposition_shape',
   'identity_password_reset_output_disposition_shape'))<>3 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='original password output disposition histories must be validated';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indexrelid=pg_catalog.to_regclass('public.capability_password_reset_delivery_origins')
  AND i.indrelid=pg_catalog.to_regclass('public.capability_identity_one_use') AND i.indisvalid AND i.indisready AND i.indislive) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='native reset origin index must be installed';
 END IF;
 SELECT pg_catalog.pg_get_triggerdef(t.oid) INTO definition
 FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 WHERE t.tgrelid='identity.commands'::pg_catalog.regclass AND t.tgname='identity_command_preparation_immutable'
 AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=19 AND t.tgconstraint=0 AND t.tgnargs=0
 AND t.tgfoid='identity.guard_command_preparation()'::pg_catalog.regprocedure
 AND p.proowner=c.relowner AND NOT p.prosecdef AND p.prorettype='pg_catalog.trigger'::pg_catalog.regtype
 AND t.tgqual IS NOT NULL
 AND ARRAY(SELECT a.attname::text FROM unnest(t.tgattr::smallint[]) n(attnum)
  JOIN pg_catalog.pg_attribute a ON a.attrelid=t.tgrelid AND a.attnum=n.attnum ORDER BY a.attname)
  =ARRAY['preparation_ciphertext','preparation_ciphertext_generation','preparation_profile','preparation_started_generation'];
 IF definition IS NULL OR right(definition,length(execution_clause))<>execution_clause THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unsupported installed command preparation guard';
 END IF;
 header := left(definition,length(definition)-length(execution_clause));
 when_at := strpos(header,' WHEN (');
 IF when_at=0 OR right(header,1)<>')' THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unsupported installed command preparation predicate';
 END IF;
 predicate := substring(header FROM when_at+7 FOR length(header)-when_at-7);
 header := left(header,when_at-1);
 EXECUTE 'DROP TRIGGER identity_command_preparation_immutable ON identity.commands';
 EXECUTE header || ' WHEN ((' || predicate || ') AND NOT (
  OLD.purpose=''` + passwordResetRequestOutputPurpose + `'' AND OLD.password_reset_request_output_erased_cascade_id IS NULL
  AND NEW.password_reset_request_output_erased_cascade_id IS NOT NULL AND NEW.password_reset_request_output_erased_generation IS NOT NULL))' || execution_clause;
END
$identity_reset_request_output$;
`
