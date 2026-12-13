package postgres

import (
	"context"
	"encoding/hex"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePasswordChangeUnclaimedInputRetirementMigrationSource adds exact
// permanent original-command refusal custody and atomic input erasure. Base
// must include the exact admission and shared/committed password-input history.
// Version expands under bounded metadata locks; ValidationVersion separately
// validates its nullable marker shape. Install both before selecting retirement.
// No existing row is attributed or retired, no index or cutoff is introduced,
// and committed-input erasure keeps its exact existing guard body. Retain the
// additive history after code rollback: refusals/dispositions are irreversible.
type UserAnonymizePasswordChangeUnclaimedInputRetirementMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load appends two forward-only native steps without database access. The
// existing migration runner owns application, finite budgets and retries.
func (s UserAnonymizePasswordChangeUnclaimedInputRetirementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidRequestKey()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(history) > migrations.MaxMigrationFiles-2 {
		return nil, invalidRequestKey()
	}
	required := passwordChangeRetirementPrerequisites()
	seen := make([]bool, len(required))
	var previous migrations.Version
	for _, m := range history {
		if m.Version() <= previous || m.Version() >= s.Version {
			return nil, invalidRequestKey()
		}
		previous = m.Version()
		if m.Name() == "identity_password_change_unclaimed_input_retirement" || m.Name() == "identity_password_change_unclaimed_input_retirement_validate" {
			return nil, invalidRequestKey()
		}
		for i, want := range required {
			if m.Name() != want.name {
				continue
			}
			exact, e := migrations.NewMigration(m.Version(), want.name, migrations.TransactionModeDefault, want.sql, "")
			if e != nil || seen[i] || m != exact {
				return nil, invalidRequestKey()
			}
			seen[i] = true
		}
	}
	for _, found := range seen {
		if !found {
			return nil, invalidRequestKey()
		}
	}
	expand, err := migrations.NewMigration(s.Version, "identity_password_change_unclaimed_input_retirement", migrations.TransactionModeDefault, passwordChangeRetirementMigrationSQL(), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_password_change_unclaimed_input_retirement_validate", migrations.TransactionModeDefault, passwordChangeRetirementValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), expand, validate), nil
}

func passwordChangeRetirementPrerequisites() []struct{ name, sql string } {
	return []struct{ name, sql string }{
		{"identity_user_anonymize_cascade", userAnonymizeCascadeSQL},
		{"identity_scim_standalone_preparation_disposition", scimStandalonePreparationDispositionSQL},
		{"identity_scim_standalone_preparation_validate", scimStandalonePreparationValidationSQL},
		{"identity_password_change_input_disposition", passwordChangeInputDispositionSQL},
	}
}

func previousPasswordChangeInputDispositionBody() string {
	_, body, _ := strings.Cut(passwordChangeInputDispositionSQL, "AS $$")
	body, _, _ = strings.Cut(body, "$$;")
	return body
}

func passwordChangeRetirementMigrationSQL() string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	oldBody := previousPasswordChangeInputDispositionBody()
	branch := `
 IF EXISTS (SELECT 1 FROM identity.identity_command_id_claims k
  WHERE k.command_id=OLD.command_id AND k.retired
  AND k.password_change_preparation_retired_by=NEW.request_preparation_erased_by) THEN
  PERFORM identity.require_password_change_unclaimed_input_disposition(OLD,NEW);
  RETURN NEW;
 END IF;
`
	newBody := strings.Replace(oldBody, "\nBEGIN\n", "\nBEGIN\n"+branch, 1)
	return `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE identity.identity_command_id_claims,identity.request_key_mappings IN ACCESS EXCLUSIVE MODE NOWAIT;
DO $password_change_retirement_prerequisites$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='identity.request_key_mappings'::regclass AND conname='identity_request_preparation_disposition_shape'
  AND contype='c' AND convalidated) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='shared request preparation disposition must be validated';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
  JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
  WHERE t.tgrelid='identity.request_key_mappings'::regclass AND t.tgname='request_key_mapping_password_change_guard'
  AND t.tgfoid='identity.guard_password_change_input_disposition()'::regprocedure
  AND t.tgtype=19 AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgconstraint=0
  AND t.tgnargs=0 AND t.tgattr::text='' AND t.tgqual IS NOT NULL
  AND p.proowner=c.relowner AND NOT p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']::text[]
  AND p.prosrc=` + quote(oldBody) + `) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='exact committed password input guard must be installed';
 END IF;
END
$password_change_retirement_prerequisites$;
ALTER TABLE identity.identity_command_id_claims
 ADD COLUMN password_change_preparation_retired_by bytea,
 ADD CONSTRAINT identity_password_change_preparation_retirement_shape CHECK (
  password_change_preparation_retired_by IS NULL OR (retired
  AND octet_length(password_change_preparation_retired_by)=16
  AND password_change_preparation_retired_by<>command_id
  AND password_change_preparation_retired_by<>decode(repeat('00',16),'hex'))) NOT VALID;

CREATE FUNCTION identity.guard_password_change_preparation_retirement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $password_change_retirement$
BEGIN
 IF TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION 'permanent command identity' USING ERRCODE='23514';
 END IF;
 IF TG_OP='DELETE' THEN
  IF OLD.password_change_preparation_retired_by IS NULL THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'irreversible password preparation retirement' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.password_change_preparation_retired_by IS NULL AND NEW.password_change_preparation_retired_by IS NULL THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'irreversible password preparation retirement' USING ERRCODE='23514';
 END IF;
 IF NEW.password_change_preparation_retired_by IS NULL THEN RETURN NEW; END IF;
 -- Optional typed refusal owners may be installed before or after this
 -- profile. A single global original cannot acquire competing custody.
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=TG_RELID AND attname='request_key_expiry_fingerprint' AND NOT attisdropped) THEN
  IF NEW.request_key_expiry_fingerprint IS NOT NULL THEN
   RAISE EXCEPTION 'conflicting request refusal custody' USING ERRCODE='23514';
  END IF;
 END IF;
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=TG_RELID AND attname='scim_preparation_retired_by' AND NOT attisdropped) THEN
  IF NEW.scim_preparation_retired_by IS NOT NULL THEN
   RAISE EXCEPTION 'conflicting request refusal custody' USING ERRCODE='23514';
  END IF;
 END IF;
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=TG_RELID AND attname='phone_reset_request_preparation_retired_by' AND NOT attisdropped) THEN
  IF NEW.phone_reset_request_preparation_retired_by IS NOT NULL THEN
   RAISE EXCEPTION 'conflicting request refusal custody' USING ERRCODE='23514';
  END IF;
 END IF;
 -- Original execution owns this same PK before its root lock. Do not inspect
 -- root/input here; deferred closure rejects a bare speculative refusal.
 RETURN NEW;
END
$password_change_retirement$;
CREATE TRIGGER password_change_preparation_retirement_immutable BEFORE INSERT OR UPDATE OR DELETE
 ON identity.identity_command_id_claims FOR EACH ROW EXECUTE FUNCTION identity.guard_password_change_preparation_retirement();
CREATE TRIGGER password_change_preparation_retirement_no_truncate BEFORE TRUNCATE
 ON identity.identity_command_id_claims FOR EACH STATEMENT EXECUTE FUNCTION identity.guard_password_change_preparation_retirement();

CREATE FUNCTION identity.password_change_unclaimed_preparation_admitted(original bytea,marker bytea) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $password_change_admitted$
` + passwordChangeRetirementAdmittedSQL + `
$password_change_admitted$;

CREATE FUNCTION identity.require_password_change_unclaimed_input_disposition(prior_mapping identity.request_key_mappings,next_mapping identity.request_key_mappings) RETURNS void
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $password_change_disposition$
DECLARE
 original_key bytea := prior_mapping.command_id;
 marker bytea := next_mapping.request_preparation_erased_by;
BEGIN
 IF (prior_mapping.actor_kind='user' AND prior_mapping.method='POST'
  AND prior_mapping.route_id='` + passwordChangeOutputPurpose + `'
  AND prior_mapping.request_preparation_identity=decode('` + hex.EncodeToString(passwordChangeInputPreparationIdentity[:]) + `','hex')
  AND prior_mapping.request_preparation_ciphertext IS NOT NULL
  AND octet_length(prior_mapping.request_preparation_ciphertext) BETWEEN 1 AND 1048576
  AND prior_mapping.request_preparation_erased_by IS NULL AND marker IS NOT NULL
  AND next_mapping.request_preparation_ciphertext IS NULL) IS NOT TRUE THEN
  RAISE EXCEPTION 'invalid unclaimed password input disposition' USING ERRCODE='23514';
 END IF;
 prior_mapping.request_preparation_ciphertext := NULL;
 next_mapping.request_preparation_ciphertext := NULL;
 prior_mapping.request_preparation_erased_by := NULL;
 next_mapping.request_preparation_erased_by := NULL;
 IF prior_mapping IS DISTINCT FROM next_mapping OR NOT identity.password_change_unclaimed_preparation_admitted(original_key,marker) THEN
  RAISE EXCEPTION 'unclaimed password input requires exact admitted retirement custody' USING ERRCODE='23514';
 END IF;
END
$password_change_disposition$;

CREATE FUNCTION identity.require_password_change_unclaimed_preparation_erased() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $password_change_erased$
BEGIN
 IF NOT identity.password_change_unclaimed_preparation_admitted(NEW.command_id,NEW.password_change_preparation_retired_by)
 OR NOT EXISTS (SELECT 1 FROM identity.request_key_mappings r WHERE r.command_id=NEW.command_id
  AND r.request_preparation_erased_by=NEW.password_change_preparation_retired_by AND r.request_preparation_ciphertext IS NULL) THEN
  RAISE EXCEPTION 'password preparation retirement requires exact same-transaction erasure' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END
$password_change_erased$;
CREATE CONSTRAINT TRIGGER password_change_preparation_retirement_requires_erasure AFTER INSERT
 ON identity.identity_command_id_claims DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN (NEW.password_change_preparation_retired_by IS NOT NULL)
 EXECUTE FUNCTION identity.require_password_change_unclaimed_preparation_erased();

CREATE OR REPLACE FUNCTION identity.guard_password_change_input_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $password_change_existing_guard$` + newBody + `$password_change_existing_guard$;`
}

// Keep the exact SQL body available to focused native plan measurements. Its
// two named bytea function parameters are the only substitutions a plan witness
// needs; the public operation and database guards execute this same body.
var passwordChangeRetirementAdmittedSQL = ` SELECT EXISTS (SELECT 1 FROM identity.request_key_mappings r
 JOIN identity.identity_command_id_claims k ON k.command_id=r.command_id AND k.retired
  AND k.password_change_preparation_retired_by=marker
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=r.tenant_id AND a.user_id=r.actor_id
  AND a.operation='identity.user.anonymize' AND a.command_key=marker
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 WHERE r.command_id=original AND r.actor_kind='user' AND r.method='POST'
 AND r.route_id='` + passwordChangeOutputPurpose + `'
 AND r.request_preparation_identity=decode('` + hex.EncodeToString(passwordChangeInputPreparationIdentity[:]) + `','hex')
 AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `'
 AND m.consumer_id='` + passwordOutputConsumer + `' AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned') AND NOT u.legal_hold
 AND (u.version,u.authority_version)=(a.user_version,a.authority_version)
 -- Same current-hold matching rule as native admission, including a released
 -- hold: placement advances privacy once, release advances only hold version.
 AND u.privacy_epoch>=a.privacy_epoch AND u.legal_hold_version>=a.legal_hold_version
 AND mod(u.legal_hold_version-a.legal_hold_version,2)=CASE WHEN a.legal_hold THEN 1 ELSE 0 END
 AND u.privacy_epoch-a.privacy_epoch=trunc((u.legal_hold_version-a.legal_hold_version)/2)
 AND NOT EXISTS (SELECT 1 FROM identity.commands j WHERE (j.tenant_id,j.purpose,j.command_id)=(r.tenant_id,r.route_id,r.command_id)))`

const passwordChangeRetirementValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.identity_command_id_claims VALIDATE CONSTRAINT identity_password_change_preparation_retirement_shape;`

func passwordChangeRetirementReadinessBodies() []any {
	sql := passwordChangeRetirementMigrationSQL()
	body := func(name, tag string) string {
		_, rest, _ := strings.Cut(sql, "FUNCTION identity."+name+"(")
		_, rest, _ = strings.Cut(rest, "AS "+tag)
		rest, _, _ = strings.Cut(rest, tag+";")
		return rest
	}
	return []any{
		body("password_change_unclaimed_preparation_admitted", "$password_change_admitted$"),
		body("require_password_change_unclaimed_input_disposition", "$password_change_disposition$"),
		body("guard_password_change_input_disposition", "$password_change_existing_guard$"),
		body("require_password_change_unclaimed_preparation_erased", "$password_change_erased$"),
		body("guard_password_change_preparation_retirement", "$password_change_retirement$"),
		passwordChangeAbortedCustodyInputGuardBody(),
	}
}

// The same canonical function bodies installed by expansion and enabled native
// trigger definitions must be present, and both shape constraints must already
// be validated. An expansion-only or weakened installation must fail before
// the caller opens input; this is one bounded catalog probe, not a family scan.
const passwordChangeRetirementStorageSQL = `SELECT NOT EXISTS (
 SELECT 1 FROM (VALUES
 ('identity.password_change_unclaimed_preparation_admitted(bytea,bytea)',$1::text,'identity.request_key_mappings','sql','s'),
 ('identity.require_password_change_unclaimed_input_disposition(identity.request_key_mappings,identity.request_key_mappings)',$2::text,'identity.request_key_mappings','plpgsql','v'),
 ('identity.guard_password_change_input_disposition()',$3::text,'identity.request_key_mappings','plpgsql','v'),
 ('identity.require_password_change_unclaimed_preparation_erased()',$4::text,'identity.identity_command_id_claims','plpgsql','v'),
 ('identity.guard_password_change_preparation_retirement()',$5::text,'identity.identity_command_id_claims','plpgsql','v')
 ) required(signature,body,relation,language,volatility)
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_class r ON r.oid=pg_catalog.to_regclass(required.relation)
  JOIN pg_catalog.pg_language l ON l.oid=p.prolang
  WHERE p.oid=pg_catalog.to_regprocedure(required.signature)
  AND (p.prosrc=required.body OR (required.signature='identity.guard_password_change_input_disposition()' AND p.prosrc=$6::text)) AND NOT p.prosecdef
  AND p.prokind='f' AND NOT p.proisstrict AND NOT p.proleakproof
  AND l.lanname=required.language AND p.provolatile::text=required.volatility
  AND p.proowner=r.relowner AND p.proconfig=ARRAY['search_path=pg_catalog']::text[])
) AND NOT EXISTS (
 SELECT 1 FROM (VALUES
 ('identity.request_key_mappings','request_key_mapping_password_change_guard','identity.guard_password_change_input_disposition()',19,false),
 ('identity.identity_command_id_claims','password_change_preparation_retirement_immutable','identity.guard_password_change_preparation_retirement()',31,false),
 ('identity.identity_command_id_claims','password_change_preparation_retirement_no_truncate','identity.guard_password_change_preparation_retirement()',34,false),
 ('identity.identity_command_id_claims','password_change_preparation_retirement_requires_erasure','identity.require_password_change_unclaimed_preparation_erased()',5,true)
 ) required(relation,name,signature,kind,deferred)
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass(required.relation) AND t.tgname=required.name
  AND t.tgfoid=pg_catalog.to_regprocedure(required.signature) AND t.tgtype=required.kind
  AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgnargs=0 AND t.tgattr::text='' AND t.tgparentid=0
  AND t.tgdeferrable=required.deferred AND t.tginitdeferred=required.deferred
  AND (t.tgconstraint<>0)=required.deferred
  AND CASE WHEN required.name='request_key_mapping_password_change_guard' THEN
   pg_catalog.pg_get_triggerdef(t.oid)='CREATE TRIGGER request_key_mapping_password_change_guard BEFORE UPDATE ON identity.request_key_mappings FOR EACH ROW WHEN (((old.route_id)::text = ''identity.password.change''::text)) EXECUTE FUNCTION identity.guard_password_change_input_disposition()'
  WHEN required.deferred THEN
   pg_catalog.pg_get_triggerdef(t.oid)='CREATE CONSTRAINT TRIGGER password_change_preparation_retirement_requires_erasure AFTER INSERT ON identity.identity_command_id_claims DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN ((new.password_change_preparation_retired_by IS NOT NULL)) EXECUTE FUNCTION identity.require_password_change_unclaimed_preparation_erased()'
  ELSE t.tgqual IS NULL END)
) AND NOT EXISTS (
 SELECT 1 FROM (VALUES ('identity.identity_command_id_claims','identity_password_change_preparation_retirement_shape'),
 ('identity.request_key_mappings','identity_request_preparation_disposition_shape')) required(relation,name)
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass(required.relation)
  AND c.conname=required.name AND c.contype='c' AND c.convalidated)
) AND NOT EXISTS (
 SELECT 1 FROM (VALUES ('identity.identity_command_id_claims'),('identity.request_key_mappings')) required(relation)
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class r WHERE r.oid=pg_catalog.to_regclass(required.relation)
  AND r.relkind='r' AND NOT r.relrowsecurity AND NOT r.relforcerowsecurity)
)`
