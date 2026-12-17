package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeOTPEnrollmentConfirmationOutputMigrationSource adds an irreversible marker
// for one original native OTP enrollment output. Install after counter
// preparation, native OTP factors and anonymization cascade histories. Select
// earlier optional preparation-trigger replacements before this source; their
// installed predicates are preserved. Upgrade replay readers before enabling
// disposal, and retain this forward schema if the caller is disabled.
type UserAnonymizeOTPEnrollmentConfirmationOutputMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load supplies metadata-only expansion with a bounded lock, then a separately
// committed constraint validation. It performs no IO, data erasure or backfill.
// The migration runner owns allocation and retry. Validation scans commands;
// schedule it with an operator-owned finite budget before enabling the caller.
func (s UserAnonymizeOTPEnrollmentConfirmationOutputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_otp_enrollment_confirmation_output_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_otp_enrollment_confirmation_output_disposition", migrations.TransactionModeDefault, otpEnrollmentConfirmationOutputDispositionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_otp_enrollment_confirmation_output_disposition_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_otp_enrollment_confirmation_output_disposition_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

const otpEnrollmentConfirmationOutputDispositionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
ALTER TABLE identity.commands
 ADD COLUMN otp_enrollment_confirmation_output_erased_cascade_id text COLLATE "C",
 ADD COLUMN otp_enrollment_confirmation_output_erased_generation numeric,
 ADD CONSTRAINT identity_otp_enrollment_confirmation_output_disposition_shape CHECK (
  num_nonnulls(otp_enrollment_confirmation_output_erased_cascade_id,otp_enrollment_confirmation_output_erased_generation)=0
  OR (num_nonnulls(otp_enrollment_confirmation_output_erased_cascade_id,otp_enrollment_confirmation_output_erased_generation)=2
   AND otp_enrollment_confirmation_output_erased_generation>=1 AND otp_enrollment_confirmation_output_erased_generation<=18446744073709551615
   AND scale(otp_enrollment_confirmation_output_erased_generation)=0
   AND otp_enrollment_confirmation_output_erased_cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
   AND otp_enrollment_confirmation_output_erased_cascade_id<>'AAAAAAAAAAAAAAAAAAAAAA'
   AND purpose='` + otpEnrollmentConfirmationOutputPurpose + `' AND state IS NOT NULL AND state='committed'
   AND terminal_class IS NOT NULL AND terminal_class='committed'
   AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
   AND preparation_started_generation IS NOT NULL AND command_plan IS NOT NULL
   AND preparation_profile IS NOT NULL AND preparation_profile=4 AND preparation_declaration IS NOT NULL)) NOT VALID;

CREATE FUNCTION identity.guard_otp_enrollment_confirmation_output_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_otp_enrollment_confirmation_output_disposition_guard',MESSAGE='OTP output disposition requires original custody';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
   'otp_enrollment_confirmation_output_erased_cascade_id','otp_enrollment_confirmation_output_erased_generation'])
  IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
   'otp_enrollment_confirmation_output_erased_cascade_id','otp_enrollment_confirmation_output_erased_generation']) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_otp_enrollment_confirmation_output_disposition_guard',MESSAGE='OTP output disposition cannot change original custody';
 END IF;
 IF OLD.otp_enrollment_confirmation_output_erased_cascade_id IS NOT NULL THEN
  IF NEW.otp_enrollment_confirmation_output_erased_cascade_id IS DISTINCT FROM OLD.otp_enrollment_confirmation_output_erased_cascade_id
   OR NEW.otp_enrollment_confirmation_output_erased_generation IS DISTINCT FROM OLD.otp_enrollment_confirmation_output_erased_generation
   OR NEW.preparation_ciphertext IS NOT NULL OR NEW.preparation_ciphertext_generation IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_otp_enrollment_confirmation_output_disposition_guard',MESSAGE='OTP output disposition is immutable';
  END IF;
  RETURN NEW;
 END IF;
 IF (OLD.purpose='` + otpEnrollmentConfirmationOutputPurpose + `' AND OLD.state='committed' AND OLD.terminal_class='committed'
  AND OLD.preparation_profile=4 AND OLD.command_plan IS NOT NULL AND OLD.preparation_declaration IS NOT NULL
  AND OLD.preparation_started_generation IS NOT NULL AND OLD.preparation_ciphertext IS NOT NULL
  AND OLD.preparation_ciphertext_generation=OLD.preparation_started_generation
  AND OLD.otp_enrollment_confirmation_output_erased_generation IS NULL
  AND NEW.otp_enrollment_confirmation_output_erased_cascade_id IS NOT NULL AND NEW.otp_enrollment_confirmation_output_erased_generation IS NOT NULL
  AND NEW.preparation_ciphertext IS NULL AND NEW.preparation_ciphertext_generation IS NULL) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_otp_enrollment_confirmation_output_disposition_guard',MESSAGE='OTP output disposition is not an exact terminal transition';
 END IF;
 -- The native unique activation tuple, retained after revocation, attributes
 -- this exact initial confirmation. Never substitute creation or last send.
 PERFORM 1 FROM identity_mfa.otp_factors f
 JOIN identity.user_anonymize_cascades a ON (a.tenant_id,a.user_id)=(f.tenant_id,f.user_id)
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id)
 WHERE (f.tenant_id,f.activation_purpose,f.activation_command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id)
 AND f.created_purpose='identity.mfa.enable' AND f.confirmed_at IS NOT NULL
 AND f.activation_before_version IS NOT NULL AND f.activation_authority_before IS NOT NULL
 AND a.tenant_id=OLD.tenant_id AND a.cascade_id=NEW.otp_enrollment_confirmation_output_erased_cascade_id
 AND a.generation=NEW.otp_enrollment_confirmation_output_erased_generation AND a.state='pending'
 AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='` + anonymizeFactorOwner + `'
 AND NOT k.retired AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version AND NOT u.legal_hold
 FOR SHARE OF f,a,m,u;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_otp_enrollment_confirmation_output_disposition_guard',MESSAGE='OTP output disposition requires current native admission';
 END IF;
 RETURN NEW;
END;
$$;

CREATE TRIGGER identity_otp_enrollment_confirmation_output_disposition_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW WHEN (NEW.otp_enrollment_confirmation_output_erased_cascade_id IS NOT NULL OR NEW.otp_enrollment_confirmation_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_otp_enrollment_confirmation_output_disposition();
CREATE TRIGGER identity_otp_enrollment_confirmation_output_disposition_update BEFORE UPDATE ON identity.commands
 FOR EACH ROW WHEN (OLD.otp_enrollment_confirmation_output_erased_cascade_id IS NOT NULL OR OLD.otp_enrollment_confirmation_output_erased_generation IS NOT NULL
  OR NEW.otp_enrollment_confirmation_output_erased_cascade_id IS NOT NULL OR NEW.otp_enrollment_confirmation_output_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_otp_enrollment_confirmation_output_disposition();
` + otpEnrollmentConfirmationOutputPreparationTriggerSQL

// Preserve the installed optional erasure exceptions, including a plain
// counter-preparation guard with no WHEN predicate, without replacing its body.
const otpEnrollmentConfirmationOutputPreparationTriggerSQL = `
DO $identity_otp_output$
DECLARE
 definition text;
 header text;
 predicate text := 'true';
 when_at integer;
 execution_clause constant text := ' EXECUTE FUNCTION identity.guard_command_preparation()';
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indrelid='identity_mfa.otp_factors'::pg_catalog.regclass AND i.indisunique
  AND i.indisvalid AND i.indisready AND i.indislive AND i.indexprs IS NULL AND i.indnkeyatts=2
  AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)='(activation_command_id IS NOT NULL)'
  AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey::smallint[]) WITH ORDINALITY n(attnum,ordinality)
   JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=n.attnum
   WHERE n.ordinality<=i.indnkeyatts ORDER BY n.ordinality)=ARRAY['tenant_id','activation_command_id']) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='native unique OTP activation origin must be installed';
 END IF;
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
  OLD.purpose=''` + otpEnrollmentConfirmationOutputPurpose + `'' AND OLD.otp_enrollment_confirmation_output_erased_cascade_id IS NULL
  AND NEW.otp_enrollment_confirmation_output_erased_cascade_id IS NOT NULL AND NEW.otp_enrollment_confirmation_output_erased_generation IS NOT NULL))' || execution_clause;
END
$identity_otp_output$;
`
