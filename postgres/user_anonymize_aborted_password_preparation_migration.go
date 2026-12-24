package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Completion and admin password set commands that do not commit keep no
// receipt that needs their prepared output, and nothing ties that output to
// its recipient. Their preparation ends with the aborted terminal instead.
func abortedPasswordPreparationPurposes() []string {
	return []string{
		passwordResetCompletionOutputPurpose, phoneResetCompletionOutputPurpose,
		emailOTPResetCompletionOutputPurpose, "identity.admin.user-password-set",
	}
}

func abortedPasswordPreparationPurposesQuotedSQL() string {
	return "(''" + strings.Join(abortedPasswordPreparationPurposes(), "'',''") + "'')"
}

// UserAnonymizeAbortedPasswordPreparationMigrationSource lets the terminal
// writer clear the preparation of a reset, phone reset, email-OTP reset
// completion or admin password set that ends aborted, and lets
// RetireAbortedPasswordPreparations clear rows that were already aborted.
// Install after the preparation schema and any selected optional
// preparation-trigger replacements, whose predicates are carried forward
// verbatim. Then set CoordinatorConfig.EraseAbortedPasswordPreparations,
// which RequireAbortedPasswordPreparationErasure checks against the marker
// function this migration creates. It adds no columns, scans no rows and
// erases nothing itself. There is no destructive downgrade.
type UserAnonymizeAbortedPasswordPreparationMigrationSource struct {
	Version migrations.Version
	// ExemptionVersion, after Version, moves the exemption into
	// identity.aborted_password_preparation_exempt so composition can compare
	// its exact source and the guard trigger's dependency on it.
	ExemptionVersion migrations.Version
}

// Load supplies one bounded-lock guard extension without I/O.
func (s UserAnonymizeAbortedPasswordPreparationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ExemptionVersion <= s.Version || s.ExemptionVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_aborted_password_preparation_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_aborted_password_preparation_erasure", migrations.TransactionModeDefault, abortedPasswordPreparationSQL(), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	exemptionSQL, built := abortedPasswordPreparationExemptionSQL()
	if !built {
		return nil, identity.UnavailableError{}
	}
	exemption, err := migrations.NewMigration(s.ExemptionVersion, "identity_aborted_password_preparation_exemption", migrations.TransactionModeDefault, exemptionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step, exemption}, nil
}

// abortedPasswordPreparationExemptionSQL adds the exemption function and
// appends its call to the live guard predicate, which keeps the first step's
// inline exemption: both admit exactly the same transition. It refuses unless
// the first step is installed.
func abortedPasswordPreparationExemptionSQL() (string, bool) {
	carry, _, found := strings.Cut(abortedPasswordPreparationTriggerSQL, " EXECUTE header || ' WHEN ((' || predicate || ') AND NOT (")
	if !found {
		return "", false
	}
	return `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
DO $prior$
BEGIN
 IF pg_catalog.to_regprocedure('identity.aborted_password_preparation_erasure()') IS NULL
  OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
   WHERE t.tgrelid='identity.commands'::pg_catalog.regclass AND t.tgname='identity_command_preparation_immutable'
   AND NOT t.tgisinternal AND strpos(pg_catalog.pg_get_triggerdef(t.oid),'` + strings.ReplaceAll(abortedPasswordPreparationPriorFragment(), "'", "''") + `')>0) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='aborted password preparation exemption requires its inline predecessor';
 END IF;
END
$prior$;
CREATE FUNCTION identity.aborted_password_preparation_exempt(o identity.commands, n identity.commands) RETURNS boolean
 LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog AS $exempt$` + abortedPasswordPreparationExemptSource() + `$exempt$;
` + carry + ` EXECUTE header || ' WHEN ((' || predicate || ') AND NOT identity.aborted_password_preparation_exempt(OLD, NEW))' || execution_clause;
END
$preparation$;
`, true
}

// abortedPasswordPreparationPriorFragment is how pg_get_triggerdef renders
// the start of the first step's inline exemption.
func abortedPasswordPreparationPriorFragment() string {
	return "(old.purpose = ANY (ARRAY['" + strings.Join(abortedPasswordPreparationPurposes(), "'::text, '") + "'::text]))"
}

// abortedPasswordPreparationExemptSource is the exact body of the exemption
// function; RequireAbortedPasswordPreparationErasure compares its prosrc.
func abortedPasswordPreparationExemptSource() string {
	return `SELECT o.purpose IN ('` + strings.Join(abortedPasswordPreparationPurposes(), "','") + `')
 AND o.state IN ('pending','aborted') AND n.state='aborted'
 AND n.preparation_ciphertext IS NULL AND n.preparation_ciphertext_generation IS NULL
 AND n.preparation_profile IS NOT DISTINCT FROM o.preparation_profile
 AND n.preparation_started_generation IS NOT DISTINCT FROM o.preparation_started_generation`
}

func abortedPasswordPreparationSQL() string {
	return `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
CREATE FUNCTION identity.aborted_password_preparation_erasure() RETURNS boolean
 LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog AS $$SELECT true$$;
` + strings.ReplaceAll(abortedPasswordPreparationTriggerSQL, "@purposes@", abortedPasswordPreparationPurposesQuotedSQL())
}

// Preserve all earlier selected preparation predicates; exempt only an
// aborted terminal (or an already aborted row) that clears the ciphertext
// and keeps every other preparation column.
const abortedPasswordPreparationTriggerSQL = `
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
 EXECUTE header || ' WHEN ((' || predicate || ') AND NOT (
  OLD.purpose IN @purposes@ AND OLD.state IN (''pending'',''aborted'') AND NEW.state=''aborted''
  AND NEW.preparation_ciphertext IS NULL AND NEW.preparation_ciphertext_generation IS NULL
  AND NEW.preparation_profile IS NOT DISTINCT FROM OLD.preparation_profile
  AND NEW.preparation_started_generation IS NOT DISTINCT FROM OLD.preparation_started_generation))' || execution_clause;
END
$preparation$;
`
