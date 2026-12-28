package postgres

import (
	"context"
	"math"
	"strconv"
	"strings"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePhoneResetRequestModernInputRetirementMigrationSource appends
// modern recipient-provenanced input retirement to the exact native historical
// retirement history. Install before selecting the modern operation. This
// forward-only metadata step neither scans nor attributes nor erases old rows.
// Its short lock timeout bounds metadata-lock acquisition; the existing runner
// owns the finite execution budget and retry. Both historical and committed
// input guards retain their prior semantics. Code rollback retains permanent
// refusal and erasure custody; there is no destructive down migration.
type UserAnonymizePhoneResetRequestModernInputRetirementMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load appends one step, preserving every predecessor's immutable bytes.
func (s UserAnonymizePhoneResetRequestModernInputRetirementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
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
	if len(history) >= migrations.MaxMigrationFiles {
		return nil, invalidRequestKey()
	}
	required := append(historicalPhoneRetirementPrerequisites(),
		struct{ name, sql string }{"identity_phone_reset_request_historical_input_retirement", historicalPhoneRetirementMigrationSQL()},
		struct{ name, sql string }{"identity_phone_reset_request_historical_input_retirement_validate", historicalPhoneRetirementValidateSQL})
	seen := make([]bool, len(required))
	var previous migrations.Version
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version || step.Name() == "identity_phone_reset_request_modern_input_retirement" {
			return nil, invalidRequestKey()
		}
		previous = step.Version()
		for i, want := range required {
			want = acceptedPhonePrerequisite(want, step)
			if step.Name() != want.name {
				continue
			}
			exact, e := migrations.NewMigration(step.Version(), want.name, migrations.TransactionModeDefault, want.sql, "")
			if e != nil || seen[i] || step != exact {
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
	step, err := migrations.NewMigration(s.Version, "identity_phone_reset_request_modern_input_retirement", migrations.TransactionModeDefault, modernPhoneRetirementMigrationSQL(), "")
	if err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

// Native predecessor bodies are reused only to extend their exact installed
// guards. Their migration definitions and checksums remain immutable.
func historicalPhoneRetirementBody(name, delimiter string) string {
	_, body, _ := strings.Cut(historicalPhoneRetirementMigrationSQL(), "CREATE FUNCTION identity."+name)
	_, body, _ = strings.Cut(body, "AS "+delimiter)
	body, _, _ = strings.Cut(body, delimiter+";")
	return body
}

func historicalPhoneRetirementGuardBody() string {
	_, body, _ := strings.Cut(historicalPhoneRetirementMigrationSQL(), "AS $phone_existing_guard$")
	body, _, _ = strings.Cut(body, "$phone_existing_guard$;")
	return body
}

func modernPhoneRetirementAdmittedBody() string {
	return strings.Replace(historicalPhoneRetirementBody("phone_historical_preparation_admitted", "$phone_admitted$"),
		"r.phone_reset_request_preparation_subject_id IS NULL", "r.phone_reset_request_preparation_subject_id=a.user_id", 1)
}

func modernPhoneRetirementDispositionBody() string {
	body := historicalPhoneRetirementBody("require_phone_historical_input_disposition", "$phone_disposition$")
	body = strings.Replace(body, "prior_mapping.phone_reset_request_preparation_subject_id IS NULL", "prior_mapping.phone_reset_request_preparation_subject_id IS NOT NULL", 1)
	return strings.NewReplacer("phone_historical_preparation_admitted", "phone_modern_preparation_admitted", "historical phone", "modern phone").Replace(body)
}

func modernPhoneRetirementGuardBody() string {
	branch := `
 IF OLD.phone_reset_request_preparation_subject_id IS NOT NULL AND EXISTS (
  SELECT 1 FROM identity.identity_command_id_claims k WHERE k.command_id=OLD.command_id AND k.retired
  AND k.phone_reset_request_preparation_retired_by=NEW.request_preparation_erased_by) THEN
  PERFORM identity.require_phone_modern_input_disposition(OLD,NEW);
  RETURN NEW;
 END IF;
`
	return strings.Replace(historicalPhoneRetirementGuardBody(), "\nBEGIN\n", "\nBEGIN\n"+branch, 1)
}

func modernPhoneRetirementClosureBody() string {
	body := historicalPhoneRetirementBody("require_phone_historical_preparation_erased", "$phone_erased$")
	return strings.Replace(body,
		"NOT identity.phone_historical_preparation_admitted(NEW.command_id,NEW.phone_reset_request_preparation_retired_by)",
		"NOT (identity.phone_historical_preparation_admitted(NEW.command_id,NEW.phone_reset_request_preparation_retired_by) OR identity.phone_modern_preparation_admitted(NEW.command_id,NEW.phone_reset_request_preparation_retired_by))", 1)
}

func modernPhoneRetirementReadinessBodies() []any {
	return []any{modernPhoneRetirementAdmittedBody(), modernPhoneRetirementDispositionBody(), modernPhoneRetirementGuardBody(), modernPhoneRetirementClosureBody(),
		historicalPhoneRetirementBody("guard_phone_historical_preparation_retirement", "$phone_retirement$"), phonePreparationSubjectGuardBody(),
		historicalPhoneRetirementBody("phone_historical_preparation_admitted", "$phone_admitted$"), historicalPhoneRetirementBody("require_phone_historical_input_disposition", "$phone_disposition$")}
}

func phonePreparationSubjectGuardBody() string {
	_, body, _ := strings.Cut(phoneResetRequestPreparationProvenanceSQL, "AS $$")
	body, _, _ = strings.Cut(body, "$$;")
	return body
}

func modernPhoneRetirementMigrationSQL() string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	prerequisite := strings.NewReplacer("phone_modern_preparation_admitted", "phone_historical_preparation_admitted", "require_phone_modern_input_disposition", "require_phone_historical_input_disposition").Replace(modernPhoneRetirementStorageSQL)
	bodies := modernPhoneRetirementReadinessBodies()
	bodies[0] = historicalPhoneRetirementBody("phone_historical_preparation_admitted", "$phone_admitted$")
	bodies[1] = historicalPhoneRetirementBody("require_phone_historical_input_disposition", "$phone_disposition$")
	bodies[2] = historicalPhoneRetirementGuardBody()
	bodies[3] = historicalPhoneRetirementBody("require_phone_historical_preparation_erased", "$phone_erased$")
	for i := len(bodies); i > 0; i-- {
		prerequisite = strings.ReplaceAll(prerequisite, "$"+strconv.Itoa(i), quote(bodies[i-1].(string)))
	}
	return `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE identity.identity_command_id_claims IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE identity.request_key_mappings IN SHARE ROW EXCLUSIVE MODE;
DO $phone_modern_retirement_prerequisites$
BEGIN
 IF NOT (` + prerequisite + `) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='exact native historical retirement and provenance guards must be installed';
 END IF;
END
$phone_modern_retirement_prerequisites$;
CREATE FUNCTION identity.phone_modern_preparation_admitted(original bytea,marker bytea) RETURNS boolean
 LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $phone_modern_admitted$` + modernPhoneRetirementAdmittedBody() + `$phone_modern_admitted$;
CREATE FUNCTION identity.require_phone_modern_input_disposition(prior_mapping identity.request_key_mappings,next_mapping identity.request_key_mappings) RETURNS void
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $phone_modern_disposition$` + modernPhoneRetirementDispositionBody() + `$phone_modern_disposition$;
CREATE OR REPLACE FUNCTION identity.guard_phone_reset_request_input_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $phone_modern_guard$` + modernPhoneRetirementGuardBody() + `$phone_modern_guard$;
CREATE OR REPLACE FUNCTION identity.require_phone_historical_preparation_erased() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $phone_modern_erased$` + modernPhoneRetirementClosureBody() + `$phone_modern_erased$;`
}

const modernPhoneRetirementStorageSQL = `SELECT NOT EXISTS (
 SELECT 1 FROM (VALUES
 ('identity.phone_modern_preparation_admitted(bytea,bytea)',$1::text,'identity.request_key_mappings'),
 ('identity.require_phone_modern_input_disposition(identity.request_key_mappings,identity.request_key_mappings)',$2::text,'identity.request_key_mappings'),
 ('identity.guard_phone_reset_request_input_disposition()',$3::text,'identity.request_key_mappings'),
 ('identity.require_phone_historical_preparation_erased()',$4::text,'identity.identity_command_id_claims'),
 ('identity.guard_phone_historical_preparation_retirement()',$5::text,'identity.identity_command_id_claims'),
 ('identity.guard_phone_reset_request_preparation_subject()',$6::text,'identity.request_key_mappings'),
 ('identity.phone_historical_preparation_admitted(bytea,bytea)',$7::text,'identity.request_key_mappings'),
 ('identity.require_phone_historical_input_disposition(identity.request_key_mappings,identity.request_key_mappings)',$8::text,'identity.request_key_mappings')
 ) required(signature,body,relation)
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_class r ON r.oid=pg_catalog.to_regclass(required.relation)
  WHERE p.oid=pg_catalog.to_regprocedure(required.signature) AND p.prosrc=required.body AND NOT p.prosecdef
  AND p.proowner=r.relowner AND p.proconfig=ARRAY['search_path=pg_catalog']::text[])
) AND NOT EXISTS (
 SELECT 1 FROM (VALUES
 ('identity.request_key_mappings','request_key_mapping_phone_reset_request_guard','identity.guard_phone_reset_request_input_disposition()',19,false),
 ('identity.request_key_mappings','request_key_mapping_phone_reset_preparation_subject','identity.guard_phone_reset_request_preparation_subject()',23,false),
 ('identity.identity_command_id_claims','phone_historical_preparation_retirement_immutable','identity.guard_phone_historical_preparation_retirement()',31,false),
 ('identity.identity_command_id_claims','phone_historical_preparation_retirement_no_truncate','identity.guard_phone_historical_preparation_retirement()',34,false),
 ('identity.identity_command_id_claims','phone_historical_preparation_retirement_requires_erasure','identity.require_phone_historical_preparation_erased()',5,true)
 ) required(relation,name,signature,kind,deferred)
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass(required.relation) AND t.tgname=required.name
  AND t.tgfoid=pg_catalog.to_regprocedure(required.signature) AND t.tgtype=required.kind
  AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgnargs=0 AND t.tgattr::text=''
  AND t.tgdeferrable=required.deferred AND t.tginitdeferred=required.deferred
  AND (t.tgconstraint<>0)=required.deferred
  AND CASE WHEN required.name='request_key_mapping_phone_reset_request_guard' THEN
   pg_catalog.pg_get_triggerdef(t.oid)='CREATE TRIGGER request_key_mapping_phone_reset_request_guard BEFORE UPDATE ON identity.request_key_mappings FOR EACH ROW WHEN (((old.route_id)::text = ''identity.phone.password-reset-request''::text)) EXECUTE FUNCTION identity.guard_phone_reset_request_input_disposition()'
  WHEN required.deferred THEN
   pg_catalog.pg_get_triggerdef(t.oid)='CREATE CONSTRAINT TRIGGER phone_historical_preparation_retirement_requires_erasure AFTER INSERT ON identity.identity_command_id_claims DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN ((new.phone_reset_request_preparation_retired_by IS NOT NULL)) EXECUTE FUNCTION identity.require_phone_historical_preparation_erased()'
  ELSE t.tgqual IS NULL END)
) AND NOT EXISTS (
 SELECT 1 FROM (VALUES ('identity.identity_command_id_claims','identity_phone_historical_preparation_retirement_shape'),
 ('identity.request_key_mappings','identity_phone_reset_request_preparation_provenance_shape'),
 ('identity.request_key_mappings','identity_request_preparation_disposition_shape')) required(relation,name)
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass(required.relation)
  AND c.conname=required.name AND c.contype='c' AND c.convalidated)
)`
