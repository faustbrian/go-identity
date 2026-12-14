package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeTOTPUnattachedEnrollmentOutputMigrationSource adds a forward-only
// marker for audited unattached TOTP noncommits, not a workflow ledger. Install
// after counter preparation, native TOTP and anonymization cascades, and selected optional
// preparation-guard migrations. Existing predicates and normal replay remain
// unchanged. Nullable base numeric avoids a constrained-domain table rewrite.
// Install expansion and separately committed validation before enabling
// the caller. No backfill or disposal runs; reverting the caller retains schema.
type UserAnonymizeTOTPUnattachedEnrollmentOutputMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies metadata-only expansion with a bounded lock, then a separate
// validation scan. The consumer's migration runner owns allocation, scheduling,
// and retry; no live deployment or operation is performed by this source.
func (s UserAnonymizeTOTPUnattachedEnrollmentOutputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_totp_unattached_enrollment_output_migration"}
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_totp_unattached_enrollment_output_disposition", migrations.TransactionModeDefault,
		totpUnattachedEnrollmentOutputMigrationSQL, "")
	if err != nil {
		return nil, err
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_totp_unattached_enrollment_output_disposition_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_totp_unattached_enrollment_output_shape;`, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{expand, validate}, nil
}

const totpUnattachedEnrollmentOutputGuardBody = `
BEGIN
 IF TG_OP='INSERT' THEN
  RAISE EXCEPTION 'TOTP unattached output requires original custody' USING ERRCODE='23514';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
  'totp_unattached_enrollment_output_erased_cascade_id','totp_unattached_enrollment_output_erased_generation'])
 IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
  'totp_unattached_enrollment_output_erased_cascade_id','totp_unattached_enrollment_output_erased_generation']) THEN
  RAISE EXCEPTION 'TOTP unattached output cannot change original custody' USING ERRCODE='23514';
 END IF;
 IF OLD.totp_unattached_enrollment_output_erased_cascade_id IS NOT NULL THEN
  IF NEW IS DISTINCT FROM OLD THEN
   RAISE EXCEPTION 'TOTP unattached output disposition is immutable' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF (OLD.purpose='identity.mfa.enable' AND OLD.state='aborted' AND OLD.terminal_class='dependency-failure'
  AND OLD.result_version=1 AND OLD.result IS NOT NULL AND OLD.terminal_at IS NOT NULL
  AND OLD.preparation_profile=4 AND OLD.command_plan IS NULL AND OLD.preparation_declaration IS NOT NULL
  AND OLD.preparation_started_generation IS NOT NULL AND OLD.preparation_ciphertext IS NOT NULL
  AND OLD.preparation_ciphertext_generation=OLD.preparation_started_generation
  AND OLD.totp_unattached_enrollment_output_erased_generation IS NULL
  AND NEW.totp_unattached_enrollment_output_erased_cascade_id IS NOT NULL
  AND NEW.totp_unattached_enrollment_output_erased_generation IS NOT NULL
  AND NEW.preparation_ciphertext IS NULL AND NEW.preparation_ciphertext_generation IS NULL) IS NOT TRUE THEN
  RAISE EXCEPTION 'TOTP unattached output requires exact dependency-failure transition' USING ERRCODE='23514';
 END IF;
 -- The registered Go owner authenticates TOTP method and exact subject/binding
 -- from the original sealed input. SQL preserves its claim, declaration and receipt.
 PERFORM 1 FROM identity.user_anonymize_cascades a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id)
 WHERE a.tenant_id=OLD.tenant_id AND a.cascade_id=NEW.totp_unattached_enrollment_output_erased_cascade_id
 AND a.generation=NEW.totp_unattached_enrollment_output_erased_generation AND a.operation='identity.user.anonymize'
 AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `'
 AND m.consumer_id='` + anonymizeFactorOwner + `' AND NOT k.retired AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned') AND NOT u.legal_hold
 AND (u.version,u.authority_version)=(a.user_version,a.authority_version)
 AND u.privacy_epoch>=a.privacy_epoch AND u.legal_hold_version>=a.legal_hold_version
 AND mod(u.legal_hold_version-a.legal_hold_version,2)=CASE WHEN a.legal_hold THEN 1 ELSE 0 END
 AND u.privacy_epoch-a.privacy_epoch=trunc((u.legal_hold_version-a.legal_hold_version)/2)
 AND NOT EXISTS (SELECT 1 FROM identity_mfa.totp_factors f
  WHERE (f.tenant_id,f.created_purpose,f.created_command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id))
 FOR SHARE OF a,m,u;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'TOTP unattached output requires current exact admission' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
`

const totpUnattachedEnrollmentOutputMigrationSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
ALTER TABLE identity.commands
 ADD COLUMN totp_unattached_enrollment_output_erased_cascade_id text COLLATE "C",
 ADD COLUMN totp_unattached_enrollment_output_erased_generation numeric,
 ADD CONSTRAINT identity_totp_unattached_enrollment_output_shape CHECK (
  num_nonnulls(totp_unattached_enrollment_output_erased_cascade_id,totp_unattached_enrollment_output_erased_generation)=0
  OR (num_nonnulls(totp_unattached_enrollment_output_erased_cascade_id,totp_unattached_enrollment_output_erased_generation)=2
   AND totp_unattached_enrollment_output_erased_cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
   AND totp_unattached_enrollment_output_erased_cascade_id<>'AAAAAAAAAAAAAAAAAAAAAA'
   AND totp_unattached_enrollment_output_erased_generation>=1 AND totp_unattached_enrollment_output_erased_generation<=18446744073709551615
   AND scale(totp_unattached_enrollment_output_erased_generation)=0
   AND purpose='identity.mfa.enable' AND state IS NOT NULL AND state='aborted' AND terminal_class IS NOT NULL AND terminal_class='dependency-failure'
   AND result_version IS NOT NULL AND result_version=1 AND result IS NOT NULL AND terminal_at IS NOT NULL
   AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
   AND preparation_started_generation IS NOT NULL AND command_plan IS NULL AND preparation_declaration IS NOT NULL
   AND preparation_profile IS NOT NULL AND preparation_profile=4)) NOT VALID;
CREATE FUNCTION identity.guard_totp_unattached_enrollment_output_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $totp_unattached_output$` + totpUnattachedEnrollmentOutputGuardBody + `$totp_unattached_output$;
CREATE TRIGGER identity_totp_unattached_enrollment_output_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW WHEN (NEW.totp_unattached_enrollment_output_erased_cascade_id IS NOT NULL OR NEW.totp_unattached_enrollment_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_totp_unattached_enrollment_output_disposition();
CREATE TRIGGER identity_totp_unattached_enrollment_output_update BEFORE UPDATE ON identity.commands
 FOR EACH ROW WHEN (OLD.totp_unattached_enrollment_output_erased_cascade_id IS NOT NULL OR OLD.totp_unattached_enrollment_output_erased_generation IS NOT NULL
  OR NEW.totp_unattached_enrollment_output_erased_cascade_id IS NOT NULL OR NEW.totp_unattached_enrollment_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_totp_unattached_enrollment_output_disposition();
` + totpUnattachedEnrollmentPreparationTriggerSQL

// Preserve the installed optional erasure exceptions and the guard body. Only
// the new named marker transition is exempted; its own guard remains mandatory.
const totpUnattachedEnrollmentPreparationTriggerSQL = `
DO $totp_unattached_preparation$
DECLARE
 definition text;
 header text;
 predicate text := 'true';
 when_at integer;
 execution_clause constant text := ' EXECUTE FUNCTION identity.guard_command_preparation()';
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indrelid='identity_mfa.totp_factors'::pg_catalog.regclass AND i.indisunique
  AND i.indisvalid AND i.indisready AND i.indislive AND i.indpred IS NULL AND i.indexprs IS NULL AND i.indnkeyatts=3
  AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey::smallint[]) WITH ORDINALITY n(attnum,ordinality)
   JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=n.attnum
   WHERE n.ordinality<=i.indnkeyatts ORDER BY n.ordinality)=ARRAY['tenant_id','created_purpose','created_command_id']) THEN
  RAISE EXCEPTION 'native unique TOTP creation origin must be installed' USING ERRCODE='55000';
 END IF;
 SELECT pg_catalog.pg_get_triggerdef(t.oid) INTO definition FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 WHERE t.tgrelid='identity.commands'::pg_catalog.regclass AND t.tgname='identity_command_preparation_immutable'
 AND t.tgfoid='identity.guard_command_preparation()'::pg_catalog.regprocedure
 AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal AND t.tgtype=19 AND t.tgnargs=0
 AND t.tgparentid=0 AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgconstraint=0
 AND p.proowner=c.relowner AND NOT p.prosecdef AND p.prorettype='pg_catalog.trigger'::pg_catalog.regtype
 AND ARRAY(SELECT a.attname::text FROM unnest(t.tgattr::smallint[]) n(attnum)
  JOIN pg_catalog.pg_attribute a ON a.attrelid=t.tgrelid AND a.attnum=n.attnum ORDER BY a.attname)
  =ARRAY['preparation_ciphertext','preparation_ciphertext_generation','preparation_profile','preparation_started_generation'];
 IF definition IS NULL OR right(definition,length(execution_clause))<>execution_clause THEN
  RAISE EXCEPTION 'unsupported installed command preparation guard' USING ERRCODE='55000';
 END IF;
 header := left(definition,length(definition)-length(execution_clause));
 when_at := strpos(header,' WHEN (');
 IF when_at<>0 THEN
  IF right(header,1)<>')' THEN
   RAISE EXCEPTION 'unsupported installed command preparation predicate' USING ERRCODE='55000';
  END IF;
  predicate := substring(header FROM when_at+7 FOR length(header)-when_at-7);
  header := left(header,when_at-1);
 END IF;
 EXECUTE 'DROP TRIGGER identity_command_preparation_immutable ON identity.commands';
 EXECUTE header || ' WHEN ((' || predicate || ') AND NOT (
  OLD.purpose=''identity.mfa.enable'' AND OLD.state=''aborted'' AND OLD.terminal_class=''dependency-failure''
  AND OLD.totp_unattached_enrollment_output_erased_cascade_id IS NULL
  AND NEW.totp_unattached_enrollment_output_erased_cascade_id IS NOT NULL
  AND NEW.totp_unattached_enrollment_output_erased_generation IS NOT NULL))' || execution_clause;
END
$totp_unattached_preparation$;
`

// CheckUserAnonymizeTOTPUnattachedEnrollmentOutputStorage validates the selected
// physical output-disposition history without reading original material or
// changing storage. Supply a finite context and borrowed transaction; the caller
// owns transaction closure. An absent, partial or incompatible install fails.
func CheckUserAnonymizeTOTPUnattachedEnrollmentOutputStorage(ctx context.Context, tx pgx.Tx) error {
	if ctx == nil || nilQueryDependency(tx) {
		return identity.InvalidInputError{Field: "user_anonymize_totp_unattached_enrollment_output_storage"}
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return identity.InvalidInputError{Field: "user_anonymize_totp_unattached_enrollment_output_storage"}
	}
	if err := ctx.Err(); err != nil {
		return readFailure(ctx, err)
	}
	return requireTOTPUnattachedEnrollmentOutputStorage(ctx, tx)
}

func requireTOTPUnattachedEnrollmentOutputStorage(ctx context.Context, tx pgx.Tx) error {
	var ready bool
	if err := tx.QueryRow(ctx, totpUnattachedEnrollmentOutputStorageSQL, totpUnattachedEnrollmentOutputGuardBody).Scan(&ready); err != nil || !ready || ctx.Err() != nil {
		return readFailure(ctx, nil)
	}
	return nil
}

const totpUnattachedEnrollmentOutputStorageSQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_class r ON r.oid=pg_catalog.to_regclass('identity.commands')
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE p.oid=pg_catalog.to_regprocedure('identity.guard_totp_unattached_enrollment_output_disposition()') AND p.prosrc=$1
 AND p.proowner=r.relowner AND NOT p.prosecdef AND p.prokind='f' AND NOT p.proisstrict AND NOT p.proleakproof
 AND p.provolatile='v' AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog']::text[])
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('identity.commands')
 AND c.conname='identity_totp_unattached_enrollment_output_shape' AND c.contype='c' AND c.convalidated)
 AND NOT EXISTS (SELECT 1 FROM (VALUES
 ('identity_totp_unattached_enrollment_output_insert',7,'CREATE TRIGGER identity_totp_unattached_enrollment_output_insert BEFORE INSERT ON identity.commands FOR EACH ROW WHEN (((new.totp_unattached_enrollment_output_erased_cascade_id IS NOT NULL) OR (new.totp_unattached_enrollment_output_erased_generation IS NOT NULL))) EXECUTE FUNCTION identity.guard_totp_unattached_enrollment_output_disposition()'),
 ('identity_totp_unattached_enrollment_output_update',19,'CREATE TRIGGER identity_totp_unattached_enrollment_output_update BEFORE UPDATE ON identity.commands FOR EACH ROW WHEN (((old.totp_unattached_enrollment_output_erased_cascade_id IS NOT NULL) OR (old.totp_unattached_enrollment_output_erased_generation IS NOT NULL) OR (new.totp_unattached_enrollment_output_erased_cascade_id IS NOT NULL) OR (new.totp_unattached_enrollment_output_erased_generation IS NOT NULL))) EXECUTE FUNCTION identity.guard_totp_unattached_enrollment_output_disposition()')
 ) required(name,kind,definition) WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands') AND t.tgname=required.name
 AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_totp_unattached_enrollment_output_disposition()') AND t.tgtype=required.kind
 AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgnargs=0 AND t.tgparentid=0
 AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgconstraint=0 AND pg_catalog.pg_get_triggerdef(t.oid)=required.definition))`
