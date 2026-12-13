package postgres

import (
	"context"
	"encoding/hex"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMFAOTPInputMigrationSource appends optional irreversible input
// disposition for original committed profile-4 OTP completions. Install after
// counter preparation, native MFA continuation/OTP-login-send and anonymization
// cascade histories. Expansion changes no existing row or migration bytes;
// validate separately before enabling the caller. The installed declaration
// guard must be the audited original. Counter/output guards are not changed.
// Retain this forward-only schema if the caller is disabled.
type UserAnonymizeMFAOTPInputMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = UserAnonymizeMFAOTPInputMigrationSource{}

// Load supplies metadata-only expansion with bounded lock acquisition and a
// separately committed validation scan. It performs no IO, erasure or backfill.
// The migration runner owns allocation, retry and the validation scan budget.
func (s UserAnonymizeMFAOTPInputMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_mfa_otp_input_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_mfa_otp_input_disposition", migrations.TransactionModeDefault, mfaOTPInputDispositionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_otp_input_disposition_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_mfa_otp_input_disposition_shape;`, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

// The canonical completion map in plan_mfa_completion.go starts with its fixed
// command ID, subject and scope. Extract that one existing ID for a native
// primary-key lookup, then compare the entire canonical subject/scope prefix.
// This does not parse a general plan or invent a redundant subject association.
// The stage independently validates the complete final plan and input wrapper.
var mfaOTPInputCompletionPrefix = hex.EncodeToString(append(append(cborText("completion"), 0xa6), append(cborText("id"), 0x76)...))

var mfaOTPInputDispositionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
ALTER TABLE identity.commands
 ADD COLUMN mfa_otp_input_erased_cascade_id text COLLATE "C",
 ADD COLUMN mfa_otp_input_erased_generation numeric,
 ADD CONSTRAINT identity_mfa_otp_input_disposition_shape CHECK (
  num_nonnulls(mfa_otp_input_erased_cascade_id,mfa_otp_input_erased_generation)=0
  OR (num_nonnulls(mfa_otp_input_erased_cascade_id,mfa_otp_input_erased_generation)=2
   AND mfa_otp_input_erased_cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
   AND mfa_otp_input_erased_cascade_id<>'AAAAAAAAAAAAAAAAAAAAAA'
   AND mfa_otp_input_erased_generation>=1 AND mfa_otp_input_erased_generation<=18446744073709551615
   AND scale(mfa_otp_input_erased_generation)=0
   AND purpose='` + mfaOTPInputPurpose + `' AND state IS NOT NULL AND state='committed'
   AND terminal_class IS NOT NULL AND terminal_class='committed'
   AND preparation_profile IS NOT NULL AND preparation_profile=4
   AND preparation_started_generation IS NOT NULL AND command_plan IS NOT NULL
   AND preparation_declaration IS NOT NULL AND preparation_declaration=command_plan)) NOT VALID;

CREATE FUNCTION identity.guard_mfa_otp_input_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
DECLARE
 completion_prefix constant bytea := decode('` + mfaOTPInputCompletionPrefix + `','hex');
 completion_at integer;
 continuation text;
 plan_head bytea;
BEGIN
 IF TG_OP='TRUNCATE' OR TG_OP='INSERT' OR TG_OP='DELETE' THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_input_disposition_guard',MESSAGE='OTP input disposition requires original custody';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['preparation_declaration','mfa_otp_input_erased_cascade_id','mfa_otp_input_erased_generation'])
  IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['preparation_declaration','mfa_otp_input_erased_cascade_id','mfa_otp_input_erased_generation']) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_input_disposition_guard',MESSAGE='OTP input disposition cannot change original custody';
 END IF;
 IF OLD.mfa_otp_input_erased_cascade_id IS NOT NULL OR OLD.mfa_otp_input_erased_generation IS NOT NULL THEN
  IF NEW IS DISTINCT FROM OLD THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_input_disposition_guard',MESSAGE='OTP input disposition is immutable';
  END IF;
  RETURN NEW;
 END IF;
 IF (OLD.purpose='` + mfaOTPInputPurpose + `' AND OLD.state='committed' AND OLD.terminal_class='committed'
  AND OLD.preparation_profile=4 AND OLD.command_plan IS NOT NULL AND octet_length(OLD.command_plan) BETWEEN 1 AND 65536
  AND OLD.preparation_started_generation IS NOT NULL AND OLD.preparation_declaration IS NOT NULL
  AND OLD.preparation_declaration<>OLD.command_plan
  AND NEW.preparation_declaration=OLD.command_plan
  AND NEW.mfa_otp_input_erased_cascade_id IS NOT NULL AND NEW.mfa_otp_input_erased_generation IS NOT NULL) IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_input_disposition_guard',MESSAGE='OTP input disposition is not an exact terminal transition';
 END IF;
 -- mfa_otp_preparation.go uses the existing canonical three-key envelope:
 -- map(3), text("plan"), bytes(final plan), text("fields"), ... .
 IF octet_length(OLD.command_plan)<24 THEN
  plan_head := decode(lpad(to_hex(64+octet_length(OLD.command_plan)),2,'0'),'hex');
 ELSIF octet_length(OLD.command_plan)<256 THEN
  plan_head := decode('58'||lpad(to_hex(octet_length(OLD.command_plan)),2,'0'),'hex');
 ELSIF octet_length(OLD.command_plan)<65536 THEN
  plan_head := decode('59'||lpad(to_hex(octet_length(OLD.command_plan)),4,'0'),'hex');
 ELSE
  plan_head := decode('5a00010000','hex');
 END IF;
 IF substring(OLD.preparation_declaration FROM 1 FOR 6)<>decode('a364706c616e','hex')
  OR substring(OLD.preparation_declaration FROM 7 FOR octet_length(plan_head))<>plan_head
  OR substring(OLD.preparation_declaration FROM 7+octet_length(plan_head) FOR octet_length(OLD.command_plan))<>OLD.command_plan
  OR substring(OLD.preparation_declaration FROM octet_length(OLD.preparation_declaration)-` + strconv.Itoa(len(cborText("profile"))+len(cborText("identity-mfa-otp-preparation-v1"))-1) + `)
    <>decode('` + hex.EncodeToString(append(cborText("profile"), cborText("identity-mfa-otp-preparation-v1")...)) + `','hex') THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_input_disposition_guard',MESSAGE='OTP input disposition requires wrapped original final plan';
 END IF;
 completion_at := position(completion_prefix IN OLD.command_plan);
 IF completion_at=0 THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_input_disposition_guard',MESSAGE='OTP input disposition requires native completion';
 END IF;
 continuation := convert_from(substring(OLD.command_plan FROM completion_at+octet_length(completion_prefix) FOR 22),'UTF8');
 PERFORM 1 FROM identity_mfa.continuations c
 JOIN identity.user_anonymize_cascades a ON (a.tenant_id,a.user_id)=(c.tenant_id,c.user_id)
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(OLD.tenant_id,OLD.purpose,OLD.command_id)
 WHERE c.tenant_id=OLD.tenant_id AND c.continuation_id=continuation AND c.state=3 AND c.version>=2
 AND c.otp_send_command_id IS NOT NULL AND c.otp_send_factor_id IS NOT NULL
 AND substring(OLD.command_plan FROM completion_at FOR octet_length(completion_prefix)+22+8+
  CASE WHEN octet_length(c.user_id)<24 THEN 1 ELSE 2 END+octet_length(c.user_id)+13+2+32)
  =completion_prefix||convert_to(c.continuation_id,'UTF8')||decode('` + hex.EncodeToString(cborText("user_id")) + `','hex')||
   CASE WHEN octet_length(c.user_id)<24 THEN decode(lpad(to_hex(96+octet_length(c.user_id)),2,'0'),'hex')
    ELSE decode('78'||lpad(to_hex(octet_length(c.user_id)),2,'0'),'hex') END||convert_to(c.user_id,'UTF8')||
   decode('` + hex.EncodeToString(cborText("scope_digest")) + `5820','hex')||c.scope_digest
 AND a.cascade_id=NEW.mfa_otp_input_erased_cascade_id AND a.generation=NEW.mfa_otp_input_erased_generation
 AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='` + anonymizeFactorOwner + `'
 AND NOT k.retired AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 AND u.version=a.user_version AND u.authority_version=a.authority_version
 AND NOT u.legal_hold AND a.privacy_epoch>=2 AND a.legal_hold_version>=1
 AND u.legal_hold_version>=a.legal_hold_version AND u.privacy_epoch>=a.privacy_epoch
 AND (a.legal_hold = (mod(u.legal_hold_version-a.legal_hold_version,2)=1))
 AND u.privacy_epoch-a.privacy_epoch=div(u.legal_hold_version-a.legal_hold_version,2)
 FOR SHARE OF c,a,m,u,k,o;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_mfa_otp_input_disposition_guard',MESSAGE='OTP input disposition requires current native admission';
 END IF;
 RETURN NEW;
END
$guard$;
CREATE TRIGGER identity_mfa_otp_input_disposition_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW WHEN (NEW.mfa_otp_input_erased_cascade_id IS NOT NULL OR NEW.mfa_otp_input_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_mfa_otp_input_disposition();
CREATE TRIGGER identity_mfa_otp_input_disposition_update BEFORE UPDATE ON identity.commands
 FOR EACH ROW WHEN (OLD.mfa_otp_input_erased_cascade_id IS NOT NULL OR OLD.mfa_otp_input_erased_generation IS NOT NULL
 OR NEW.mfa_otp_input_erased_cascade_id IS NOT NULL OR NEW.mfa_otp_input_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_mfa_otp_input_disposition();
CREATE TRIGGER identity_mfa_otp_input_disposition_delete BEFORE DELETE ON identity.commands
 FOR EACH ROW WHEN (OLD.mfa_otp_input_erased_cascade_id IS NOT NULL OR OLD.mfa_otp_input_erased_generation IS NOT NULL)
 EXECUTE FUNCTION identity.guard_mfa_otp_input_disposition();
CREATE TRIGGER identity_mfa_otp_input_disposition_no_truncate BEFORE TRUNCATE ON identity.commands
 FOR EACH STATEMENT EXECUTE FUNCTION identity.guard_mfa_otp_input_disposition();
` + mfaOTPInputDeclarationTriggerSQL

const mfaOTPInputDeclarationTriggerSQL = `
DO $declaration$
DECLARE
 definition text;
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
 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 WHERE t.tgrelid='identity.commands'::pg_catalog.regclass AND t.tgname='identity_preparation_declaration_immutable'
 AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=19 AND t.tgconstraint=0 AND t.tgnargs=0 AND t.tgqual IS NULL
 AND t.tgfoid='identity.guard_preparation_declaration()'::pg_catalog.regprocedure
 AND p.proowner=c.relowner AND NOT p.prosecdef AND p.prorettype='pg_catalog.trigger'::pg_catalog.regtype
 AND p.prosrc=expected_body AND p.proconfig=ARRAY['search_path=pg_catalog']
 AND ARRAY(SELECT a.attname::text FROM unnest(t.tgattr::smallint[]) n(attnum)
  JOIN pg_catalog.pg_attribute a ON a.attrelid=t.tgrelid AND a.attnum=n.attnum)=ARRAY['preparation_declaration'];
 IF definition IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='unsupported installed preparation declaration guard';
 END IF;
 DROP TRIGGER identity_preparation_declaration_immutable ON identity.commands;
 CREATE TRIGGER identity_preparation_declaration_immutable BEFORE UPDATE OF preparation_declaration ON identity.commands
 FOR EACH ROW WHEN (NOT ((OLD.purpose='` + mfaOTPInputPurpose + `' AND OLD.state='committed' AND OLD.terminal_class='committed'
  AND OLD.preparation_profile=4 AND OLD.command_plan IS NOT NULL AND NEW.preparation_declaration=OLD.command_plan
  AND OLD.mfa_otp_input_erased_cascade_id IS NULL AND OLD.mfa_otp_input_erased_generation IS NULL
  AND NEW.mfa_otp_input_erased_cascade_id IS NOT NULL AND NEW.mfa_otp_input_erased_generation IS NOT NULL) IS TRUE))
 EXECUTE FUNCTION identity.guard_preparation_declaration();
END
$declaration$;`
