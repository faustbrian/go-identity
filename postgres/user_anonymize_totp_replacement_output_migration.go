package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeTOTPReplacementOutputMigrationSource adds an irreversible
// marker for one original native TOTP replacement output. Install after counter
// preparation, native TOTP replacement/proof/recovery histories and the
// anonymization cascade. Select preceding optional preparation-trigger
// replacements first; their installed predicates are preserved. Upgrade replay
// readers before enabling disposition and retain this schema when disabling it.
// Keep this history if the expansion has already been applied, even when
// validation is pending. For a new populated installation, select the numeric
// migration source instead: PostgreSQL 18 rewrites the command journal when
// adding this legacy CHECK-constrained domain column.
type UserAnonymizeTOTPReplacementOutputMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies the published expansion with a bounded lock acquisition and
// separately committed constraint validation. It performs no IO, erasure or
// backfill. On PostgreSQL 18 the lock timeout does not bound the journal
// rewrite once the lock is held. There is no destructive downgrade; reverting
// the caller leaves retained custody intact.
func (s UserAnonymizeTOTPReplacementOutputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_totp_replacement_output_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_totp_replacement_output_disposition", migrations.TransactionModeDefault, totpReplacementOutputDispositionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_totp_replacement_output_disposition_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_totp_replacement_output_disposition_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

const totpReplacementOutputDispositionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
ALTER TABLE identity.commands
 ADD COLUMN totp_replacement_output_erased_cascade_id text COLLATE "C",
 ADD COLUMN totp_replacement_output_erased_generation identity.version,
 ADD CONSTRAINT identity_totp_replacement_output_disposition_shape CHECK (
  num_nonnulls(totp_replacement_output_erased_cascade_id,totp_replacement_output_erased_generation)=0
  OR (num_nonnulls(totp_replacement_output_erased_cascade_id,totp_replacement_output_erased_generation)=2
   AND purpose='` + totpReplacementOutputPurpose + `' AND state IS NOT NULL AND state='committed'
   AND terminal_class IS NOT NULL AND terminal_class='committed'
   AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
   AND preparation_started_generation IS NOT NULL AND command_plan IS NOT NULL
   AND preparation_profile IS NOT NULL AND preparation_profile=4 AND preparation_declaration IS NOT NULL)) NOT VALID;
` + totpReplacementOutputGuardSQL + totpReplacementOutputPreparationTriggerSQL

const totpReplacementOutputGuardSQL = `
CREATE FUNCTION identity.guard_totp_replacement_output_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_totp_replacement_output_disposition_guard',MESSAGE='replacement output disposition requires original custody';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
   'totp_replacement_output_erased_cascade_id','totp_replacement_output_erased_generation'])
  IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
   'totp_replacement_output_erased_cascade_id','totp_replacement_output_erased_generation']) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_totp_replacement_output_disposition_guard',MESSAGE='replacement output disposition cannot change original custody';
 END IF;
 IF OLD.totp_replacement_output_erased_cascade_id IS NOT NULL THEN
  IF NEW.totp_replacement_output_erased_cascade_id IS DISTINCT FROM OLD.totp_replacement_output_erased_cascade_id
   OR NEW.totp_replacement_output_erased_generation IS DISTINCT FROM OLD.totp_replacement_output_erased_generation
   OR NEW.preparation_ciphertext IS NOT NULL OR NEW.preparation_ciphertext_generation IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_totp_replacement_output_disposition_guard',MESSAGE='replacement output disposition is immutable';
  END IF;
  RETURN NEW;
 END IF;
 IF (OLD.purpose='` + totpReplacementOutputPurpose + `' AND OLD.state='committed' AND OLD.terminal_class='committed'
  AND OLD.preparation_profile=4 AND OLD.command_plan IS NOT NULL AND OLD.preparation_declaration=OLD.command_plan
  AND OLD.preparation_started_generation IS NOT NULL AND OLD.preparation_ciphertext IS NOT NULL
  AND OLD.preparation_ciphertext_generation=OLD.preparation_started_generation
  AND OLD.totp_replacement_output_erased_generation IS NULL
  AND NEW.totp_replacement_output_erased_cascade_id IS NOT NULL AND NEW.totp_replacement_output_erased_generation IS NOT NULL
  AND NEW.preparation_ciphertext IS NULL AND NEW.preparation_ciphertext_generation IS NULL) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_totp_replacement_output_disposition_guard',MESSAGE='replacement output disposition is not an exact terminal transition';
 END IF;
 -- factor-update also carries rename/removal and OTP. Only retained native
 -- replacement effects and matching TOTP/recovery/proof creation prove origin.
 PERFORM 1 FROM identity_mfa.totp_factors n
 JOIN identity_mfa.factor_update_effects e ON e.tenant_id=n.tenant_id AND e.user_id=n.user_id
  AND e.command_id=n.created_command_id AND e.purpose=n.created_purpose
  AND e.replacement_factor_id=n.factor_id AND e.factor_id=n.replaces_factor_id
 JOIN identity_mfa.factor_verifications v ON v.tenant_id=e.tenant_id AND v.user_id=e.user_id AND v.proof_id=e.proof_id
  AND v.used_command_id=e.command_id AND v.used_purpose=e.purpose
 JOIN identity_mfa.recovery_sets s ON (s.tenant_id,s.created_purpose,s.created_command_id)=(n.tenant_id,n.created_purpose,n.created_command_id)
  AND s.user_id=n.user_id AND s.set_id=n.factor_id AND s.factor_id=n.factor_id
 JOIN identity.user_anonymize_cascades a ON (a.tenant_id,a.user_id)=(n.tenant_id,n.user_id)
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id)
 WHERE (n.tenant_id,n.created_purpose,n.created_command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id)
 AND e.action=3 AND e.after_version=e.before_version+1 AND n.replaces_version=e.after_version
 AND n.factor_id<>n.replaces_factor_id AND e.before_authority=e.after_authority AND e.before_authority<18446744073709551615
 AND s.code_count BETWEEN 1 AND 64 AND s.code_count=(SELECT count(*) FROM identity_mfa.recovery_codes q WHERE q.tenant_id=s.tenant_id AND q.set_id=s.set_id)
 AND a.tenant_id=OLD.tenant_id AND a.cascade_id=NEW.totp_replacement_output_erased_cascade_id
 AND a.generation=NEW.totp_replacement_output_erased_generation AND a.state='pending'
 AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='` + anonymizeFactorOwner + `'
 AND NOT k.retired AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version AND NOT u.legal_hold
 FOR SHARE OF n,e,v,s,a,m,u;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_totp_replacement_output_disposition_guard',MESSAGE='replacement output disposition requires current native admission';
 END IF;
 RETURN NEW;
END
$guard$;

CREATE TRIGGER identity_totp_replacement_output_disposition_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW WHEN (NEW.totp_replacement_output_erased_cascade_id IS NOT NULL OR NEW.totp_replacement_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_totp_replacement_output_disposition();
CREATE TRIGGER identity_totp_replacement_output_disposition_update BEFORE UPDATE ON identity.commands
 FOR EACH ROW WHEN (OLD.totp_replacement_output_erased_cascade_id IS NOT NULL OR OLD.totp_replacement_output_erased_generation IS NOT NULL
  OR NEW.totp_replacement_output_erased_cascade_id IS NOT NULL OR NEW.totp_replacement_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_totp_replacement_output_disposition();
`

// Preserve all earlier selected preparation predicates; exempt only the
// transition owned by the new custody trigger, not factor-update generally.
const totpReplacementOutputPreparationTriggerSQL = `
DO $preparation$
DECLARE
 definition text;
 header text;
 predicate text := 'true';
 when_at integer;
 relation regclass;
 execution_clause constant text := ' EXECUTE FUNCTION identity.guard_command_preparation()';
BEGIN
 FOREACH relation IN ARRAY ARRAY['identity_mfa.totp_factors'::pg_catalog.regclass,'identity_mfa.recovery_sets'::pg_catalog.regclass] LOOP
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_index i
   WHERE i.indrelid=relation AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive
   AND i.indpred IS NULL AND i.indexprs IS NULL AND i.indnkeyatts=3
   AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey::smallint[]) WITH ORDINALITY n(attnum,ordinality)
    JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=n.attnum
    WHERE n.ordinality<=i.indnkeyatts ORDER BY n.ordinality)=ARRAY['tenant_id','created_purpose','created_command_id']) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='native unique replacement creation origins must be installed';
  END IF;
 END LOOP;
 SELECT pg_catalog.pg_get_triggerdef(t.oid) INTO definition
 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 WHERE t.tgrelid='identity.commands'::pg_catalog.regclass AND t.tgname='identity_command_preparation_immutable'
 AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=19 AND t.tgconstraint=0 AND t.tgnargs=0
 AND t.tgfoid='identity.guard_command_preparation()'::pg_catalog.regprocedure
 AND p.proowner=c.relowner AND NOT p.prosecdef AND p.prorettype='pg_catalog.trigger'::pg_catalog.regtype
 AND ARRAY(SELECT a.attname::text FROM unnest(t.tgattr::smallint[]) n(attnum)
  JOIN pg_catalog.pg_attribute a ON a.attrelid=t.tgrelid AND a.attnum=n.attnum ORDER BY a.attname)
  =ARRAY['preparation_ciphertext','preparation_ciphertext_generation','preparation_profile','preparation_started_generation'];
 IF definition IS NULL OR right(definition,length(execution_clause))<>execution_clause THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='unsupported installed command preparation guard';
 END IF;
 header := left(definition,length(definition)-length(execution_clause));
 when_at := strpos(header,' WHEN (');
 IF when_at<>0 THEN
  IF right(header,1)<>')' THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='unsupported installed command preparation predicate';
  END IF;
  predicate := substring(header FROM when_at+7 FOR length(header)-when_at-7);
  header := left(header,when_at-1);
 END IF;
 EXECUTE 'DROP TRIGGER identity_command_preparation_immutable ON identity.commands';
 EXECUTE header || ' WHEN ((' || predicate || ') AND NOT (
  OLD.purpose=''` + totpReplacementOutputPurpose + `'' AND OLD.totp_replacement_output_erased_cascade_id IS NULL
  AND NEW.totp_replacement_output_erased_cascade_id IS NOT NULL AND NEW.totp_replacement_output_erased_generation IS NOT NULL))' || execution_clause;
END
$preparation$;
`
