package postgres

import (
	"context"
	"encoding/hex"
	"math"
	"strconv"
	"strings"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordChangeAbortedCustodyMigrationSource supports erasure
// after the native, unattached profile-4 dependency-failure terminal. The
// committed and unclaimed guards retain their predecessor behavior. Retain
// the history on code rollback: erased input and output cannot be restored.
type UserAnonymizePasswordChangeAbortedCustodyMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load appends a guarded expansion and separate validation; neither erases data.
func (s UserAnonymizePasswordChangeAbortedCustodyMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	required := passwordChangeAbortedCustodyPrerequisites()
	seen := make([]bool, len(required))
	var previous migrations.Version
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version || step.Name() == "identity_password_change_aborted_custody" || step.Name() == "identity_password_change_aborted_custody_validate" {
			return nil, invalidRequestKey()
		}
		previous = step.Version()
		for i, want := range required {
			if step.Name() != want.name {
				composing, ok := composingPreparationStep(want.name)
				if !ok || step.Name() != composing.name {
					continue
				}
				want = composing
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
	expand, err := migrations.NewMigration(s.Version, "identity_password_change_aborted_custody", migrations.TransactionModeDefault, passwordChangeAbortedCustodyMigrationSQL(), "")
	if err != nil {
		return nil, err
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_password_change_aborted_custody_validate", migrations.TransactionModeDefault, passwordChangeAbortedCustodyValidateSQL, "")
	if err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), expand, validate), nil
}

const passwordChangeOutputDispositionValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_password_change_output_disposition_shape;`

func passwordChangeAbortedCustodyPrerequisites() []struct{ name, sql string } {
	return append(passwordChangeRetirementPrerequisites(),
		struct{ name, sql string }{"identity_command_preparation_counters", counterPreparationSchemaSQL},
		struct{ name, sql string }{"identity_password_change_output_disposition", passwordChangeOutputDispositionSQL},
		struct{ name, sql string }{"identity_password_change_output_disposition_validate", passwordChangeOutputDispositionValidateSQL},
		struct{ name, sql string }{"identity_password_change_unclaimed_input_retirement", passwordChangeRetirementMigrationSQL()},
		struct{ name, sql string }{"identity_password_change_unclaimed_input_retirement_validate", passwordChangeRetirementValidateSQL})
}

func previousPasswordChangeRetirementInputGuardBody() string {
	_, rest, _ := strings.Cut(passwordChangeRetirementMigrationSQL(), "AS $password_change_existing_guard$")
	body, _, _ := strings.Cut(rest, "$password_change_existing_guard$;")
	return body
}

func passwordChangeAbortedCustodyInputGuardBody() string {
	branch := `
 IF EXISTS (SELECT 1 FROM identity.commands c WHERE (c.tenant_id,c.purpose,c.command_id)=(OLD.tenant_id,OLD.route_id,OLD.command_id)
  AND c.state='aborted') THEN
  PERFORM identity.require_password_change_aborted_input_disposition(OLD,NEW);
  RETURN NEW;
 END IF;
`
	return strings.Replace(previousPasswordChangeRetirementInputGuardBody(), "\nBEGIN\n", "\nBEGIN\n"+branch, 1)
}

func previousPasswordChangeOutputGuardBody() string {
	_, body, _ := strings.Cut(passwordChangeOutputDispositionTriggerSQL, "AS $$")
	body, _, _ = strings.Cut(body, "$$;")
	return body
}

func passwordChangeAbortedCustodyOutputGuardBody() string {
	branch := `
 IF TG_OP='UPDATE' AND OLD.state='aborted' AND OLD.password_change_output_erased_cascade_id IS NULL THEN
  PERFORM identity.require_password_change_aborted_output_disposition(OLD,NEW);
  RETURN NEW;
 END IF;
`
	return strings.Replace(previousPasswordChangeOutputGuardBody(), "\nBEGIN\n", "\nBEGIN\n"+branch, 1)
}

// Original and marker are point keys. This helper checks frozen custody and
// current admission only; the Go operation authenticates the native declaration
// and original encrypted input without opening generated output.
var passwordChangeAbortedCustodyAdmittedSQL = ` SELECT EXISTS (SELECT 1 FROM identity.request_key_mappings r
 JOIN identity.identity_command_id_claims k ON k.command_id=r.command_id AND NOT k.retired
  AND (k.tenant_id,k.purpose)=(r.tenant_id,r.route_id)
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(r.tenant_id,r.route_id,r.command_id)
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=r.tenant_id AND a.user_id=r.actor_id AND a.command_key=marker
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 JOIN identity.commands o ON (o.tenant_id,o.purpose,o.command_id)=(a.tenant_id,a.operation,a.command_key)
 WHERE r.command_id=original AND r.actor_kind='user' AND r.method='POST' AND r.route_id='` + passwordChangeOutputPurpose + `'
 AND r.request_preparation_identity=decode('` + hex.EncodeToString(passwordChangeInputPreparationIdentity[:]) + `','hex')
 AND c.state='aborted' AND c.terminal_class='dependency-failure' AND c.result_version=1 AND c.result IS NOT NULL AND c.terminal_at IS NOT NULL
 AND c.command_plan IS NULL AND c.preparation_profile=4 AND c.preparation_declaration IS NOT NULL AND c.preparation_started_generation IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM identity_password.replacements p WHERE p.tenant_id=r.tenant_id AND p.command_id=r.command_id)
 AND a.operation='identity.user.anonymize' AND a.state='pending' AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `'
 AND m.consumer_id='` + passwordOutputConsumer + `' AND o.state='committed' AND o.terminal_class='committed'
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned') AND NOT u.legal_hold
 AND (u.version,u.authority_version)=(a.user_version,a.authority_version)
 AND u.privacy_epoch>=a.privacy_epoch AND u.legal_hold_version>=a.legal_hold_version
 AND mod(u.legal_hold_version-a.legal_hold_version,2)=CASE WHEN a.legal_hold THEN 1 ELSE 0 END
 AND u.privacy_epoch-a.privacy_epoch=trunc((u.legal_hold_version-a.legal_hold_version)/2))`

const passwordChangeAbortedCustodyInputDispositionBody = `
DECLARE
 original_key bytea := prior_mapping.command_id;
 marker bytea := next_mapping.request_preparation_erased_by;
BEGIN
 IF (prior_mapping.actor_kind='user' AND prior_mapping.method='POST' AND prior_mapping.route_id='identity.password.change'
  AND prior_mapping.request_preparation_ciphertext IS NOT NULL AND octet_length(prior_mapping.request_preparation_ciphertext) BETWEEN 1 AND 1048576
  AND prior_mapping.request_preparation_erased_by IS NULL AND marker IS NOT NULL AND next_mapping.request_preparation_ciphertext IS NULL) IS NOT TRUE THEN
  RAISE EXCEPTION 'invalid aborted password input disposition' USING ERRCODE='23514';
 END IF;
 prior_mapping.request_preparation_ciphertext := NULL;
 next_mapping.request_preparation_ciphertext := NULL;
 prior_mapping.request_preparation_erased_by := NULL;
 next_mapping.request_preparation_erased_by := NULL;
 IF prior_mapping IS DISTINCT FROM next_mapping OR NOT identity.password_change_aborted_custody_admitted(original_key,marker)
 OR NOT EXISTS (SELECT 1 FROM identity.commands c JOIN identity.user_anonymize_cascades a
  ON (a.tenant_id,a.cascade_id,a.generation)=(c.tenant_id,c.password_change_output_erased_cascade_id,c.password_change_output_erased_generation)
  WHERE c.command_id=original_key AND c.tenant_id=prior_mapping.tenant_id AND c.purpose=prior_mapping.route_id
  AND a.command_key=marker AND c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL) THEN
  RAISE EXCEPTION 'aborted password input requires exact output disposition' USING ERRCODE='23514';
 END IF;
END
`

const passwordChangeAbortedCustodyOutputDispositionBody = `
DECLARE
 marker bytea;
BEGIN
 IF (prior_command.purpose='identity.password.change' AND prior_command.state='aborted' AND prior_command.terminal_class='dependency-failure'
  AND prior_command.preparation_profile=4 AND prior_command.command_plan IS NULL AND prior_command.preparation_declaration IS NOT NULL
  AND prior_command.preparation_started_generation IS NOT NULL AND prior_command.preparation_ciphertext IS NOT NULL
  AND prior_command.preparation_ciphertext_generation=prior_command.preparation_started_generation
  AND prior_command.password_change_output_erased_cascade_id IS NULL AND prior_command.password_change_output_erased_generation IS NULL
  AND next_command.password_change_output_erased_cascade_id IS NOT NULL AND next_command.password_change_output_erased_generation IS NOT NULL
  AND next_command.preparation_ciphertext IS NULL AND next_command.preparation_ciphertext_generation IS NULL) IS NOT TRUE THEN
  RAISE EXCEPTION 'invalid aborted password output disposition' USING ERRCODE='23514';
 END IF;
 SELECT a.command_key INTO marker FROM identity.user_anonymize_cascades a
 WHERE (a.tenant_id,a.cascade_id,a.generation)=(prior_command.tenant_id,next_command.password_change_output_erased_cascade_id,next_command.password_change_output_erased_generation);
 prior_command.preparation_ciphertext := NULL;
 prior_command.preparation_ciphertext_generation := NULL;
 next_command.password_change_output_erased_cascade_id := NULL;
 next_command.password_change_output_erased_generation := NULL;
 IF prior_command IS DISTINCT FROM next_command OR marker IS NULL
 OR NOT identity.password_change_aborted_custody_admitted(prior_command.command_id,marker) THEN
  RAISE EXCEPTION 'aborted password output requires current original custody' USING ERRCODE='23514';
 END IF;
END
`

const passwordChangeAbortedCustodyClosureBody = `
BEGIN
 IF NOT EXISTS (SELECT 1 FROM identity.request_key_mappings r JOIN identity.user_anonymize_cascades a
  ON (a.tenant_id,a.cascade_id,a.generation)=(NEW.tenant_id,NEW.password_change_output_erased_cascade_id,NEW.password_change_output_erased_generation)
  WHERE r.command_id=NEW.command_id AND r.tenant_id=NEW.tenant_id AND r.route_id=NEW.purpose
  AND r.request_preparation_ciphertext IS NULL AND r.request_preparation_erased_by=a.command_key) THEN
  RAISE EXCEPTION 'aborted password custody requires atomic input erasure' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END
`

const passwordChangeAbortedCustodyShape = `CHECK (
 num_nonnulls(password_change_output_erased_cascade_id,password_change_output_erased_generation)=0
 OR (num_nonnulls(password_change_output_erased_cascade_id,password_change_output_erased_generation)=2
  AND purpose='identity.password.change' AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
  AND preparation_started_generation IS NOT NULL AND preparation_profile IS NOT NULL
  AND ((state IS NOT NULL AND state='committed' AND terminal_class IS NOT NULL AND terminal_class='committed'
   AND command_plan IS NOT NULL AND preparation_profile IN (2,4))
   OR (state IS NOT NULL AND state='aborted' AND terminal_class IS NOT NULL AND terminal_class='dependency-failure'
    AND command_plan IS NULL AND preparation_profile=4 AND preparation_declaration IS NOT NULL
    AND result_version=1 AND result IS NOT NULL AND terminal_at IS NOT NULL))))`

const passwordChangeAbortedCustodyValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_password_change_output_disposition_shape;`

func passwordChangeAbortedCustodyReadinessBodies() []any {
	return []any{passwordChangeAbortedCustodyAdmittedSQL, passwordChangeAbortedCustodyInputDispositionBody,
		passwordChangeAbortedCustodyInputGuardBody(), passwordChangeAbortedCustodyOutputDispositionBody,
		passwordChangeAbortedCustodyOutputGuardBody(), passwordChangeAbortedCustodyClosureBody}
}

func passwordChangeAbortedCustodyMigrationSQL() string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	prerequisite := passwordChangeRetirementStorageSQL
	bodies := passwordChangeRetirementReadinessBodies()
	for i := len(bodies); i > 0; i-- {
		prerequisite = strings.ReplaceAll(prerequisite, "$"+strconv.Itoa(i), quote(bodies[i-1].(string)))
	}
	return `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE identity.identity_command_id_claims,identity.commands,identity.request_key_mappings IN ACCESS EXCLUSIVE MODE NOWAIT;
DO $password_aborted_prerequisites$
BEGIN
 IF NOT (` + prerequisite + `) OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_class r ON r.oid='identity.commands'::regclass JOIN pg_catalog.pg_language l ON l.oid=p.prolang
  WHERE p.oid=pg_catalog.to_regprocedure('identity.guard_password_change_output_disposition()') AND p.prosrc=` + quote(previousPasswordChangeOutputGuardBody()) + `
  AND p.proowner=r.relowner AND NOT p.prosecdef AND p.prokind='f' AND NOT p.proisstrict AND NOT p.proleakproof
  AND p.provolatile='v' AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog']::text[])
 OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid='identity.commands'::regclass
  AND c.conname='identity_password_change_output_disposition_shape' AND c.contype='c' AND c.convalidated) THEN
  RAISE EXCEPTION 'exact validated password custody predecessors required' USING ERRCODE='55000';
 END IF;
END
$password_aborted_prerequisites$;
ALTER TABLE identity.commands DROP CONSTRAINT identity_password_change_output_disposition_shape;
ALTER TABLE identity.commands ADD CONSTRAINT identity_password_change_output_disposition_shape ` + passwordChangeAbortedCustodyShape + ` NOT VALID;
CREATE FUNCTION identity.password_change_aborted_custody_admitted(original bytea,marker bytea) RETURNS boolean
 LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $password_aborted_admitted$` + passwordChangeAbortedCustodyAdmittedSQL + `$password_aborted_admitted$;
CREATE FUNCTION identity.require_password_change_aborted_input_disposition(prior_mapping identity.request_key_mappings,next_mapping identity.request_key_mappings) RETURNS void
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $password_aborted_input$` + passwordChangeAbortedCustodyInputDispositionBody + `$password_aborted_input$;
CREATE FUNCTION identity.require_password_change_aborted_output_disposition(prior_command identity.commands,next_command identity.commands) RETURNS void
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $password_aborted_output$` + passwordChangeAbortedCustodyOutputDispositionBody + `$password_aborted_output$;
CREATE FUNCTION identity.require_password_change_aborted_custody_erased() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $password_aborted_closure$` + passwordChangeAbortedCustodyClosureBody + `$password_aborted_closure$;
CREATE CONSTRAINT TRIGGER password_change_aborted_custody_requires_erasure AFTER UPDATE ON identity.commands
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN (OLD.password_change_output_erased_cascade_id IS NULL AND NEW.password_change_output_erased_cascade_id IS NOT NULL AND NEW.state='aborted')
 EXECUTE FUNCTION identity.require_password_change_aborted_custody_erased();
CREATE OR REPLACE FUNCTION identity.guard_password_change_output_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $password_aborted_existing_output$` + passwordChangeAbortedCustodyOutputGuardBody() + `$password_aborted_existing_output$;
CREATE OR REPLACE FUNCTION identity.guard_password_change_input_disposition() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $password_aborted_existing_input$` + passwordChangeAbortedCustodyInputGuardBody() + `$password_aborted_existing_input$;`
}

func requirePasswordChangeAbortedCustodyStorage(ctx context.Context, tx pgx.Tx) error {
	if err := requirePasswordChangeInputRetirement(ctx, tx); err != nil {
		return err
	}
	var ready bool
	if err := tx.QueryRow(ctx, passwordChangeAbortedCustodyStorageSQL, passwordChangeAbortedCustodyReadinessBodies()...).Scan(&ready); err != nil || !ready || ctx.Err() != nil {
		return readFailure(ctx, nil)
	}
	return nil
}

const passwordChangeAbortedCustodyStorageSQL = `SELECT NOT EXISTS (
 SELECT 1 FROM (VALUES
 ('identity.password_change_aborted_custody_admitted(bytea,bytea)',$1::text,'identity.request_key_mappings','sql','s'),
 ('identity.require_password_change_aborted_input_disposition(identity.request_key_mappings,identity.request_key_mappings)',$2::text,'identity.request_key_mappings','plpgsql','v'),
 ('identity.guard_password_change_input_disposition()',$3::text,'identity.request_key_mappings','plpgsql','v'),
 ('identity.require_password_change_aborted_output_disposition(identity.commands,identity.commands)',$4::text,'identity.commands','plpgsql','v'),
 ('identity.guard_password_change_output_disposition()',$5::text,'identity.commands','plpgsql','v'),
 ('identity.require_password_change_aborted_custody_erased()',$6::text,'identity.commands','plpgsql','v')
 ) required(signature,body,relation,language,volatility)
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_class r ON r.oid=pg_catalog.to_regclass(required.relation)
  JOIN pg_catalog.pg_language l ON l.oid=p.prolang
  WHERE p.oid=pg_catalog.to_regprocedure(required.signature) AND p.prosrc=required.body AND NOT p.prosecdef
  AND p.prokind='f' AND NOT p.proisstrict AND NOT p.proleakproof AND l.lanname=required.language AND p.provolatile::text=required.volatility
  AND p.proowner=r.relowner AND p.proconfig=ARRAY['search_path=pg_catalog']::text[])
 ) AND NOT EXISTS (SELECT 1 FROM (VALUES
  ('identity_password_change_output_disposition_insert',7,'CREATE TRIGGER identity_password_change_output_disposition_insert BEFORE INSERT ON identity.commands FOR EACH ROW WHEN (((new.password_change_output_erased_cascade_id IS NOT NULL) OR (new.password_change_output_erased_generation IS NOT NULL))) EXECUTE FUNCTION identity.guard_password_change_output_disposition()'),
  ('identity_password_change_output_disposition_update',19,'CREATE TRIGGER identity_password_change_output_disposition_update BEFORE UPDATE OF password_change_output_erased_cascade_id, password_change_output_erased_generation, preparation_profile, preparation_started_generation, preparation_ciphertext_generation, preparation_ciphertext ON identity.commands FOR EACH ROW WHEN (((old.password_change_output_erased_cascade_id IS NOT NULL) OR (old.password_change_output_erased_generation IS NOT NULL) OR (new.password_change_output_erased_cascade_id IS NOT NULL) OR (new.password_change_output_erased_generation IS NOT NULL))) EXECUTE FUNCTION identity.guard_password_change_output_disposition()')
 ) required(name,kind,definition)
 WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands')
  AND t.tgname=required.name AND t.tgfoid=pg_catalog.to_regprocedure('identity.guard_password_change_output_disposition()')
  AND t.tgtype=required.kind AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgnargs=0 AND t.tgparentid=0
  AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgconstraint=0 AND pg_catalog.pg_get_triggerdef(t.oid)=required.definition))
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('identity.commands')
  AND c.conname='identity_password_change_output_disposition_shape' AND c.contype='c' AND c.convalidated)
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=pg_catalog.to_regclass('identity.commands')
  AND t.tgname='password_change_aborted_custody_requires_erasure'
  AND t.tgfoid=pg_catalog.to_regprocedure('identity.require_password_change_aborted_custody_erased()') AND t.tgtype=17
  AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgnargs=0 AND t.tgattr::text='' AND t.tgparentid=0
  AND t.tgdeferrable AND t.tginitdeferred AND t.tgconstraint<>0
  AND pg_catalog.pg_get_triggerdef(t.oid)='CREATE CONSTRAINT TRIGGER password_change_aborted_custody_requires_erasure AFTER UPDATE ON identity.commands DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (((old.password_change_output_erased_cascade_id IS NULL) AND (new.password_change_output_erased_cascade_id IS NOT NULL) AND (new.state = ''aborted''::text))) EXECUTE FUNCTION identity.require_password_change_aborted_custody_erased()')`
