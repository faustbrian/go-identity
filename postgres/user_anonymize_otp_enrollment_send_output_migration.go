package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeOTPEnrollmentSendOutputMigrationSource adds an irreversible
// terminal-output marker after request-key preparation, counter preparation,
// native OTP enrollment and anonymization admission histories. Earlier optional
// preparation-trigger replacements must be installed first. Install and validate
// this expansion, then upgrade terminal readers before enabling disposition.
// Disabling the caller leaves this forward schema in place; no backfill runs.
type UserAnonymizeOTPEnrollmentSendOutputMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies metadata-only expansion with bounded locking followed by
// separately committed CHECK validation. It performs no IO or data erasure.
// The migration runner owns allocation/retry; validation scans commands and
// needs an operator-owned finite budget before activating the caller.
func (s UserAnonymizeOTPEnrollmentSendOutputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_otp_enrollment_send_output_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_otp_enrollment_send_output_disposition", migrations.TransactionModeDefault, otpEnrollmentSendOutputDispositionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_otp_enrollment_send_output_disposition_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_otp_enrollment_send_output_disposition_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

// Base numeric plus NOT VALID avoids the populated-table rewrite incurred by
// adding identity.version's constrained domain. Validation preserves its range.
const otpEnrollmentSendOutputDispositionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
ALTER TABLE identity.commands
 ADD COLUMN otp_enrollment_send_output_erased_cascade_id text COLLATE "C",
 ADD COLUMN otp_enrollment_send_output_erased_generation numeric,
 ADD CONSTRAINT identity_otp_enrollment_send_output_disposition_shape CHECK (
  num_nonnulls(otp_enrollment_send_output_erased_cascade_id,otp_enrollment_send_output_erased_generation)=0
  OR (num_nonnulls(otp_enrollment_send_output_erased_cascade_id,otp_enrollment_send_output_erased_generation)=2
   AND otp_enrollment_send_output_erased_cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
   AND otp_enrollment_send_output_erased_cascade_id<>'AAAAAAAAAAAAAAAAAAAAAA'
   AND otp_enrollment_send_output_erased_generation>=1 AND otp_enrollment_send_output_erased_generation<=18446744073709551615
   AND scale(otp_enrollment_send_output_erased_generation)=0
   AND purpose='` + otpEnrollmentSendOutputPurpose + `' AND state IS NOT NULL AND state='committed'
   AND terminal_class IS NOT NULL AND terminal_class='committed'
   AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
   AND preparation_started_generation IS NOT NULL AND command_plan IS NOT NULL
   AND preparation_profile IS NOT NULL AND preparation_profile=4 AND preparation_declaration IS NOT NULL)) NOT VALID;

CREATE FUNCTION identity.guard_otp_enrollment_send_output_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_otp_enrollment_send_output_disposition_guard',MESSAGE='send output disposition requires original custody';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
   'otp_enrollment_send_output_erased_cascade_id','otp_enrollment_send_output_erased_generation'])
  IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
   'otp_enrollment_send_output_erased_cascade_id','otp_enrollment_send_output_erased_generation']) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_otp_enrollment_send_output_disposition_guard',MESSAGE='send output disposition cannot change original custody';
 END IF;
 IF OLD.otp_enrollment_send_output_erased_cascade_id IS NOT NULL THEN
  IF NEW.otp_enrollment_send_output_erased_cascade_id IS DISTINCT FROM OLD.otp_enrollment_send_output_erased_cascade_id
   OR NEW.otp_enrollment_send_output_erased_generation IS DISTINCT FROM OLD.otp_enrollment_send_output_erased_generation
   OR NEW.preparation_ciphertext IS NOT NULL OR NEW.preparation_ciphertext_generation IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_otp_enrollment_send_output_disposition_guard',MESSAGE='send output disposition is immutable';
  END IF;
  RETURN NEW;
 END IF;
 IF (OLD.purpose='` + otpEnrollmentSendOutputPurpose + `' AND OLD.state='committed' AND OLD.terminal_class='committed'
  AND OLD.preparation_profile=4 AND OLD.command_plan IS NOT NULL AND OLD.preparation_declaration IS NOT NULL
  AND OLD.preparation_started_generation IS NOT NULL AND OLD.preparation_ciphertext IS NOT NULL
  AND OLD.preparation_ciphertext_generation=OLD.preparation_started_generation
  AND OLD.otp_enrollment_send_output_erased_generation IS NULL
  AND NEW.otp_enrollment_send_output_erased_cascade_id IS NOT NULL AND NEW.otp_enrollment_send_output_erased_generation IS NOT NULL
  AND NEW.preparation_ciphertext IS NULL AND NEW.preparation_ciphertext_generation IS NULL) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_otp_enrollment_send_output_disposition_guard',MESSAGE='send output disposition is not an exact terminal transition';
 END IF;
 -- Only the coordinator writes claims/journals. The Go boundary decodes their
 -- canonical authenticated RecordID/schema/plan; this guard independently
 -- fences the original mapped actor's current admission, not a latest send.
 PERFORM 1 FROM identity.request_key_mappings r
 JOIN identity.user_anonymize_cascades a ON (a.tenant_id,a.user_id)=(r.tenant_id,r.actor_id)
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id)
 WHERE (r.tenant_id,r.command_id)=(OLD.tenant_id,OLD.command_id)
 AND r.actor_kind='user' AND r.method='POST' AND r.route_id=OLD.purpose
 AND a.tenant_id=OLD.tenant_id AND a.cascade_id=NEW.otp_enrollment_send_output_erased_cascade_id
 AND a.generation=NEW.otp_enrollment_send_output_erased_generation AND a.state='pending'
 AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='` + anonymizeFactorOwner + `'
 AND NOT k.retired AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version
 AND NOT u.legal_hold AND a.privacy_epoch>=2 AND a.legal_hold_version>=1
 AND u.legal_hold_version>=a.legal_hold_version AND u.privacy_epoch>=a.privacy_epoch
 AND (a.legal_hold = (mod(u.legal_hold_version-a.legal_hold_version,2)=1))
 AND u.privacy_epoch-a.privacy_epoch=div(u.legal_hold_version-a.legal_hold_version,2)
 FOR SHARE OF r,a,m,u,k,o;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_otp_enrollment_send_output_disposition_guard',MESSAGE='send output disposition requires current original mapped admission';
 END IF;
 RETURN NEW;
END
$guard$;

CREATE TRIGGER identity_otp_enrollment_send_output_disposition_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW WHEN (NEW.otp_enrollment_send_output_erased_cascade_id IS NOT NULL OR NEW.otp_enrollment_send_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_otp_enrollment_send_output_disposition();
CREATE TRIGGER identity_otp_enrollment_send_output_disposition_update BEFORE UPDATE ON identity.commands
 FOR EACH ROW WHEN (OLD.otp_enrollment_send_output_erased_cascade_id IS NOT NULL OR OLD.otp_enrollment_send_output_erased_generation IS NOT NULL
  OR NEW.otp_enrollment_send_output_erased_cascade_id IS NOT NULL OR NEW.otp_enrollment_send_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_otp_enrollment_send_output_disposition();
` + otpEnrollmentSendOutputPreparationTriggerSQL

// Preserve installed optional exceptions and the guard body. A marked
// transition still passes the independent disposition guard above.
const otpEnrollmentSendOutputPreparationTriggerSQL = `
DO $preparation$
DECLARE
 definition text;
 header text;
 predicate text := 'true';
 when_at integer;
 execution_clause constant text := ' EXECUTE FUNCTION identity.guard_command_preparation()';
BEGIN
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
  OLD.purpose=''` + otpEnrollmentSendOutputPurpose + `'' AND OLD.state=''committed'' AND OLD.terminal_class=''committed''
  AND OLD.preparation_profile=4 AND OLD.command_plan IS NOT NULL AND OLD.preparation_declaration IS NOT NULL
  AND OLD.preparation_started_generation IS NOT NULL AND OLD.preparation_ciphertext IS NOT NULL
  AND OLD.preparation_ciphertext_generation=OLD.preparation_started_generation
  AND OLD.otp_enrollment_send_output_erased_cascade_id IS NULL AND OLD.otp_enrollment_send_output_erased_generation IS NULL
  AND NEW.otp_enrollment_send_output_erased_cascade_id IS NOT NULL AND NEW.otp_enrollment_send_output_erased_generation IS NOT NULL
  AND NEW.preparation_ciphertext IS NULL AND NEW.preparation_ciphertext_generation IS NULL) IS TRUE))' || execution_clause;
END
$preparation$;
`
