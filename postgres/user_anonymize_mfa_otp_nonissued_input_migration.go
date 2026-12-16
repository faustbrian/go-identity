package postgres

import (
	"context"
	"encoding/hex"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMFAOTPNonissuedInputMigrationSource appends exact denied-before-
// generation input disposal after direct-subject attribution and the existing
// declaration guard. Install/validate before selecting the new Stage owner.
// Earlier trigger predicates and function bodies remain intact; rollback is
// unsupported. Loading performs no IO, retirement, erasure or legacy backfill.
type UserAnonymizeMFAOTPNonissuedInputMigrationSource struct{ Version, ValidationVersion migrations.Version }

func (s UserAnonymizeMFAOTPNonissuedInputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_mfa_otp_nonissued_input_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_mfa_otp_nonissued_input_disposition", migrations.TransactionModeDefault, mfaOTPNonissuedInputDispositionSQL, "")
	if err != nil {
		return nil, err
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_otp_nonissued_input_disposition_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s'; ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_mfa_otp_nonissued_input_shape;`, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{expand, validate}, nil
}

var mfaOTPNonissuedInputDispositionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
ALTER TABLE identity.commands
 ADD COLUMN mfa_otp_nonissued_input_erased_cascade_id text COLLATE "C",
 ADD COLUMN mfa_otp_nonissued_input_erased_generation numeric,
 ADD CONSTRAINT identity_mfa_otp_nonissued_input_shape CHECK (
 num_nonnulls(mfa_otp_nonissued_input_erased_cascade_id,mfa_otp_nonissued_input_erased_generation)=0 OR (
 num_nonnulls(mfa_otp_nonissued_input_erased_cascade_id,mfa_otp_nonissued_input_erased_generation)=2
 AND mfa_otp_nonissued_input_erased_cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
 AND mfa_otp_nonissued_input_erased_cascade_id<>'AAAAAAAAAAAAAAAAAAAAAA'
 AND mfa_otp_nonissued_input_erased_generation>=1 AND mfa_otp_nonissued_input_erased_generation<=18446744073709551615
 AND scale(mfa_otp_nonissued_input_erased_generation)=0
 AND purpose='identity.mfa.otp-verify' AND state IS NOT NULL AND state='aborted' AND terminal_class IS NOT NULL AND terminal_class='denied'
 AND result_version IS NOT NULL AND result_version=1 AND preparation_profile IS NOT NULL AND preparation_profile=4 AND mfa_direct_origin_subject_id IS NOT NULL
 AND preparation_started_generation IS NULL AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND command_plan IS NOT NULL AND preparation_declaration IS NOT NULL AND preparation_declaration=command_plan)) NOT VALID;

CREATE FUNCTION identity.guard_mfa_otp_nonissued_input() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
DECLARE plan_head bytea;
BEGIN
 IF TG_OP<>'UPDATE' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_nonissued_input_guard',MESSAGE='nonissued OTP disposition requires original custody';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['preparation_declaration','mfa_otp_nonissued_input_erased_cascade_id','mfa_otp_nonissued_input_erased_generation'])
 IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['preparation_declaration','mfa_otp_nonissued_input_erased_cascade_id','mfa_otp_nonissued_input_erased_generation']) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_nonissued_input_guard',MESSAGE='nonissued OTP disposition cannot change original custody';
 END IF;
 IF OLD.mfa_otp_nonissued_input_erased_cascade_id IS NOT NULL OR OLD.mfa_otp_nonissued_input_erased_generation IS NOT NULL THEN
  IF NEW IS DISTINCT FROM OLD THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_nonissued_input_guard',MESSAGE='nonissued OTP disposition is immutable';
  END IF;
  RETURN NEW;
 END IF;
 IF (OLD.purpose='identity.mfa.otp-verify' AND OLD.state='aborted' AND OLD.terminal_class='denied'
 AND OLD.result_version=1 AND OLD.result IS NOT NULL AND OLD.preparation_profile=4
 AND OLD.mfa_direct_origin_subject_id IS NOT NULL AND OLD.command_plan IS NOT NULL
 AND octet_length(OLD.command_plan) BETWEEN 1 AND 65536 AND OLD.preparation_declaration IS NOT NULL
 AND OLD.preparation_declaration<>OLD.command_plan AND OLD.preparation_started_generation IS NULL
 AND OLD.preparation_ciphertext IS NULL AND OLD.preparation_ciphertext_generation IS NULL
 AND NEW.preparation_declaration=OLD.command_plan AND NEW.mfa_otp_nonissued_input_erased_cascade_id IS NOT NULL
 AND NEW.mfa_otp_nonissued_input_erased_generation IS NOT NULL) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_nonissued_input_guard',MESSAGE='nonissued OTP disposition requires terminal pre-generation denial';
 END IF;
 IF octet_length(OLD.command_plan)<24 THEN
  plan_head := decode(lpad(to_hex(64+octet_length(OLD.command_plan)),2,'0'),'hex');
 ELSIF octet_length(OLD.command_plan)<256 THEN
  plan_head := decode('58'||lpad(to_hex(octet_length(OLD.command_plan)),2,'0'),'hex');
 ELSIF octet_length(OLD.command_plan)<65536 THEN
  plan_head := decode('59'||lpad(to_hex(octet_length(OLD.command_plan)),4,'0'),'hex');
 ELSE plan_head := decode('5a00010000','hex'); END IF;
 IF substring(OLD.preparation_declaration FROM 1 FOR 6)<>decode('a364706c616e','hex')
 OR substring(OLD.preparation_declaration FROM 7 FOR octet_length(plan_head))<>plan_head
 OR substring(OLD.preparation_declaration FROM 7+octet_length(plan_head) FOR octet_length(OLD.command_plan))<>OLD.command_plan
 OR substring(OLD.preparation_declaration FROM octet_length(OLD.preparation_declaration)-` + strconv.Itoa(len(cborText("profile"))+len(cborText("identity-mfa-otp-preparation-v1"))-1) + `)
 <>decode('` + hex.EncodeToString(append(cborText("profile"), cborText("identity-mfa-otp-preparation-v1")...)) + `','hex') THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_nonissued_input_guard',MESSAGE='nonissued OTP disposition requires wrapped original plan';
 END IF;
 PERFORM 1 FROM identity.user_anonymize_cascades a
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id)
 WHERE a.tenant_id=OLD.tenant_id AND a.user_id=OLD.mfa_direct_origin_subject_id
 AND a.cascade_id=NEW.mfa_otp_nonissued_input_erased_cascade_id AND a.generation=NEW.mfa_otp_nonissued_input_erased_generation
 AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='identity/mfa'
 AND NOT k.retired AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version
 AND NOT u.legal_hold AND a.privacy_epoch>=2 AND a.legal_hold_version>=1
 AND u.legal_hold_version>=a.legal_hold_version AND u.privacy_epoch>=a.privacy_epoch
 AND (a.legal_hold=(mod(u.legal_hold_version-a.legal_hold_version,2)=1))
 AND u.privacy_epoch-a.privacy_epoch=div(u.legal_hold_version-a.legal_hold_version,2)
 FOR SHARE OF a,m,u,k,o;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_nonissued_input_guard',MESSAGE='nonissued OTP disposition requires current original admission';
 END IF;
 RETURN NEW;
END
$guard$;
CREATE TRIGGER identity_mfa_otp_nonissued_input_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW WHEN(NEW.mfa_otp_nonissued_input_erased_cascade_id IS NOT NULL OR NEW.mfa_otp_nonissued_input_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_mfa_otp_nonissued_input();
CREATE TRIGGER identity_mfa_otp_nonissued_input_update BEFORE UPDATE ON identity.commands
 FOR EACH ROW WHEN(OLD.mfa_otp_nonissued_input_erased_cascade_id IS NOT NULL OR OLD.mfa_otp_nonissued_input_erased_generation IS NOT NULL
 OR NEW.mfa_otp_nonissued_input_erased_cascade_id IS NOT NULL OR NEW.mfa_otp_nonissued_input_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_mfa_otp_nonissued_input();
CREATE TRIGGER identity_mfa_otp_nonissued_input_delete BEFORE DELETE ON identity.commands
 FOR EACH ROW WHEN(OLD.mfa_otp_nonissued_input_erased_cascade_id IS NOT NULL OR OLD.mfa_otp_nonissued_input_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_mfa_otp_nonissued_input();
CREATE TRIGGER identity_mfa_otp_nonissued_input_no_truncate BEFORE TRUNCATE ON identity.commands
 FOR EACH STATEMENT EXECUTE FUNCTION identity.guard_mfa_otp_nonissued_input();
` + mfaOTPNonissuedInputDeclarationPredicateSQL

// Preserve the installed original declaration function and every predecessor
// predicate; append just this independently guarded transition's exception.
const mfaOTPNonissuedInputDeclarationPredicateSQL = `DO $declaration$
DECLARE definition text; header text; predicate text := 'true'; when_at integer;
 execution_clause constant text := ' EXECUTE FUNCTION identity.guard_preparation_declaration()';
 expected_body constant text := $body$
BEGIN
 IF OLD.preparation_declaration IS NOT NULL AND NEW.preparation_declaration IS DISTINCT FROM OLD.preparation_declaration THEN
  RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='identity preparation declaration immutable';
 END IF;
 RETURN NEW;
END;
$body$;
BEGIN
 SELECT pg_catalog.pg_get_triggerdef(t.oid) INTO definition
 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 WHERE t.tgrelid='identity.commands'::regclass AND t.tgname='identity_preparation_declaration_immutable'
 AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=19 AND t.tgconstraint=0 AND t.tgnargs=0
 AND t.tgfoid='identity.guard_preparation_declaration()'::regprocedure AND p.proowner=c.relowner
 AND NOT p.prosecdef AND p.prorettype='pg_catalog.trigger'::regtype AND p.prosrc=expected_body AND p.proconfig=ARRAY['search_path=pg_catalog']
 AND ARRAY(SELECT a.attname::text FROM unnest(t.tgattr::smallint[]) n(attnum)
 JOIN pg_catalog.pg_attribute a ON a.attrelid=t.tgrelid AND a.attnum=n.attnum)=ARRAY['preparation_declaration'];
 IF definition IS NULL OR right(definition,length(execution_clause))<>execution_clause THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='unsupported installed preparation declaration guard';
 END IF;
 header := left(definition,length(definition)-length(execution_clause)); when_at := strpos(header,' WHEN (');
 IF when_at<>0 THEN
  IF right(header,1)<>')' THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='unsupported preparation declaration predicate'; END IF;
  predicate := substring(header FROM when_at+7 FOR length(header)-when_at-7); header := left(header,when_at-1);
 END IF;
 EXECUTE 'DROP TRIGGER identity_preparation_declaration_immutable ON identity.commands';
 EXECUTE header || ' WHEN ((' || predicate || ') AND NOT ((OLD.purpose=''identity.mfa.otp-verify''
 AND OLD.state=''aborted'' AND OLD.terminal_class=''denied'' AND OLD.preparation_profile=4
 AND OLD.preparation_started_generation IS NULL AND OLD.preparation_ciphertext IS NULL AND OLD.preparation_ciphertext_generation IS NULL
 AND OLD.command_plan IS NOT NULL AND NEW.preparation_declaration=OLD.command_plan
 AND OLD.mfa_otp_nonissued_input_erased_cascade_id IS NULL AND OLD.mfa_otp_nonissued_input_erased_generation IS NULL
 AND NEW.mfa_otp_nonissued_input_erased_cascade_id IS NOT NULL AND NEW.mfa_otp_nonissued_input_erased_generation IS NOT NULL) IS TRUE))' || execution_clause;
END
$declaration$;`
