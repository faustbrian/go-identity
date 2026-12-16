package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeTrustedDeviceRevokeOutputMigrationSource adds irreversible disposition
// of the committed native authenticated trusted-device revoke preparation, not its
// signed verification record. Allocate unoccupied versions after native factor
// verification, counter preparation and anonymization cascade histories. Select
// earlier optional preparation-trigger replacements first; their predicates and
// guard function remain intact. Install and validate this schema before enabling
// disposition, after upgrading replay readers. Retain the forward schema if its
// caller is disabled; there is no destructive downgrade.
type UserAnonymizeTrustedDeviceRevokeOutputMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = UserAnonymizeTrustedDeviceRevokeOutputMigrationSource{}

// Load supplies metadata-only expansion with bounded lock acquisition followed
// by separately committed validation. It performs no IO, erasure or backfill.
// The migration runner owns allocation and retry; budget the validation scan of
// commands before enabling the caller.
func (s UserAnonymizeTrustedDeviceRevokeOutputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_trusted_device_revoke_output_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_trusted_device_revoke_output_disposition", migrations.TransactionModeDefault, trustedDeviceRevokeOutputDispositionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_trusted_device_revoke_output_disposition_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_trusted_device_revoke_output_disposition_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

// Base numeric plus a separately validated bounded-integer check avoids the
// populated-journal rewrite caused by adding a constrained domain column.
const trustedDeviceRevokeOutputDispositionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
ALTER TABLE identity.commands
 ADD COLUMN trusted_device_revoke_output_erased_cascade_id text COLLATE "C",
 ADD COLUMN trusted_device_revoke_output_erased_generation numeric,
 ADD CONSTRAINT identity_trusted_device_revoke_output_disposition_shape CHECK (
  num_nonnulls(trusted_device_revoke_output_erased_cascade_id,trusted_device_revoke_output_erased_generation)=0
  OR (num_nonnulls(trusted_device_revoke_output_erased_cascade_id,trusted_device_revoke_output_erased_generation)=2
   AND trusted_device_revoke_output_erased_cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
   AND trusted_device_revoke_output_erased_cascade_id<>'AAAAAAAAAAAAAAAAAAAAAA'
   AND trusted_device_revoke_output_erased_generation>=1 AND trusted_device_revoke_output_erased_generation<=18446744073709551615
   AND scale(trusted_device_revoke_output_erased_generation)=0
   AND purpose='` + trustedDeviceRevokeOutputPurpose + `' AND state IS NOT NULL AND state='committed'
   AND terminal_class IS NOT NULL AND terminal_class='committed'
   AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
   AND preparation_started_generation IS NOT NULL AND command_plan IS NOT NULL
   AND preparation_profile IS NOT NULL AND preparation_profile=4
   AND preparation_declaration IS NOT NULL AND preparation_declaration=command_plan)) NOT VALID;

CREATE FUNCTION identity.guard_trusted_device_revoke_output_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_trusted_device_revoke_output_disposition_guard',MESSAGE='trusted-device revoke disposition requires original custody';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
   'trusted_device_revoke_output_erased_cascade_id','trusted_device_revoke_output_erased_generation'])
  IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
   'trusted_device_revoke_output_erased_cascade_id','trusted_device_revoke_output_erased_generation']) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_trusted_device_revoke_output_disposition_guard',MESSAGE='trusted-device revoke disposition cannot change original custody';
 END IF;
 IF OLD.trusted_device_revoke_output_erased_cascade_id IS NOT NULL THEN
  IF NEW.trusted_device_revoke_output_erased_cascade_id IS DISTINCT FROM OLD.trusted_device_revoke_output_erased_cascade_id
   OR NEW.trusted_device_revoke_output_erased_generation IS DISTINCT FROM OLD.trusted_device_revoke_output_erased_generation
   OR NEW.preparation_ciphertext IS NOT NULL OR NEW.preparation_ciphertext_generation IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_trusted_device_revoke_output_disposition_guard',MESSAGE='trusted-device revoke disposition is immutable';
  END IF;
  RETURN NEW;
 END IF;
 IF (OLD.purpose='` + trustedDeviceRevokeOutputPurpose + `' AND OLD.state='committed' AND OLD.terminal_class='committed'
  AND OLD.preparation_profile=4 AND OLD.command_plan IS NOT NULL AND OLD.preparation_declaration=OLD.command_plan
  AND OLD.preparation_started_generation IS NOT NULL AND OLD.preparation_ciphertext IS NOT NULL
  AND OLD.preparation_ciphertext_generation=OLD.preparation_started_generation
  AND OLD.trusted_device_revoke_output_erased_generation IS NULL
  AND NEW.trusted_device_revoke_output_erased_cascade_id IS NOT NULL AND NEW.trusted_device_revoke_output_erased_generation IS NOT NULL
  AND NEW.preparation_ciphertext IS NULL AND NEW.preparation_ciphertext_generation IS NULL) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_trusted_device_revoke_output_disposition_guard',MESSAGE='trusted-device revoke disposition is not an exact terminal transition';
 END IF;
 -- Native revoke consumes one factor verification atomically with its
 -- immutable device tombstones. Neither current device nor current authority
 -- is ownership evidence; a disposed signed record leaves this lineage intact.
 PERFORM 1 FROM identity.user_anonymize_cascades a
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id)
 WHERE (SELECT count(*)=1 AND bool_and(proved) FROM (
  SELECT p.used_at IS NOT NULL AND p.enrollment_version>=1 AND p.factor_authority_version>=1 AS proved
  FROM identity_mfa.factor_verifications p
  WHERE p.tenant_id=a.tenant_id AND p.user_id=a.user_id AND p.used_command_id=OLD.command_id
  AND p.used_purpose='` + trustedDeviceRevokeOutputPurpose + `'
  ORDER BY p.proof_id LIMIT 2 FOR SHARE OF p) proof)
 AND (SELECT count(*) BETWEEN 1 AND 100 AND min(d.revocation_authority_version)=max(d.revocation_authority_version)
  FROM (SELECT t.revocation_authority_version FROM identity_mfa.trusted_devices t
   WHERE t.tenant_id=a.tenant_id AND t.user_id=a.user_id AND t.state='revoked'
   AND t.revoked_purpose=OLD.purpose AND t.revoked_command_id=OLD.command_id
   ORDER BY t.device_id LIMIT 101 FOR SHARE OF t) d)
 AND a.tenant_id=OLD.tenant_id AND a.cascade_id=NEW.trusted_device_revoke_output_erased_cascade_id
 AND a.generation=NEW.trusted_device_revoke_output_erased_generation AND a.state='pending'
 AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='` + anonymizeFactorOwner + `'
 AND NOT k.retired AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version
 -- A completed hold placement advances privacy once; release advances only
 -- the hold version. Match anonymizedExportHoldMatches for current hold=false.
 AND NOT u.legal_hold AND a.privacy_epoch>=2 AND a.legal_hold_version>=1
 AND u.legal_hold_version>=a.legal_hold_version AND u.privacy_epoch>=a.privacy_epoch
 AND (a.legal_hold = (mod(u.legal_hold_version-a.legal_hold_version,2)=1))
 AND u.privacy_epoch-a.privacy_epoch=div(u.legal_hold_version-a.legal_hold_version,2)
 FOR SHARE OF a,m,u,k,o;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_trusted_device_revoke_output_disposition_guard',MESSAGE='trusted-device revoke disposition requires current native admission';
 END IF;
 RETURN NEW;
END
$guard$;

CREATE TRIGGER identity_trusted_device_revoke_output_disposition_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW WHEN (NEW.trusted_device_revoke_output_erased_cascade_id IS NOT NULL OR NEW.trusted_device_revoke_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_trusted_device_revoke_output_disposition();
CREATE TRIGGER identity_trusted_device_revoke_output_disposition_update BEFORE UPDATE ON identity.commands
 FOR EACH ROW WHEN (OLD.trusted_device_revoke_output_erased_cascade_id IS NOT NULL OR OLD.trusted_device_revoke_output_erased_generation IS NOT NULL
  OR NEW.trusted_device_revoke_output_erased_cascade_id IS NOT NULL OR NEW.trusted_device_revoke_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_trusted_device_revoke_output_disposition();
` + trustedDeviceRevokeOutputPreparationTriggerSQL

// Extend the installed trigger predicate, never its original function body.
// Existing optional dispositions keep their exceptions; all other preparation
// transitions continue through the original guard. IS TRUE keeps NULL closed.
const trustedDeviceRevokeOutputPreparationTriggerSQL = `
DO $preparation$
DECLARE
 definition text;
 header text;
 predicate text := 'true';
 when_at integer;
 execution_clause constant text := ' EXECUTE FUNCTION identity.guard_command_preparation()';
BEGIN
 -- The caller must install the consumed-proof and native tombstone indexes
 -- before this history; index creation is separately concurrent and owned by
 -- the migration composition, not by this metadata transaction.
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
 EXECUTE header || ' WHEN ((' || predicate || ') AND NOT ((
  OLD.purpose=''` + trustedDeviceRevokeOutputPurpose + `'' AND OLD.state=''committed'' AND OLD.terminal_class=''committed''
  AND OLD.preparation_profile=4 AND OLD.command_plan IS NOT NULL AND OLD.preparation_declaration=OLD.command_plan
  AND OLD.preparation_started_generation IS NOT NULL AND OLD.preparation_ciphertext IS NOT NULL
  AND OLD.preparation_ciphertext_generation=OLD.preparation_started_generation
  AND OLD.trusted_device_revoke_output_erased_cascade_id IS NULL AND OLD.trusted_device_revoke_output_erased_generation IS NULL
  AND NEW.trusted_device_revoke_output_erased_cascade_id IS NOT NULL AND NEW.trusted_device_revoke_output_erased_generation IS NOT NULL
  AND NEW.preparation_ciphertext IS NULL AND NEW.preparation_ciphertext_generation IS NULL) IS TRUE))' || execution_clause;
END
$preparation$;
`
