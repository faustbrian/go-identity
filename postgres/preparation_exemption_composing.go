package postgres

import (
	"context"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// The password output dispositions originally replaced the whole
// identity_command_preparation_immutable predicate. Installed after any
// disposition that appends its own exemption, that replacement would erase
// it, so Reference refuses it and the features can be enabled in only one
// order. The composing forms below install the same columns, constraints,
// guards and exemption, but extend the installed predicate exactly like the
// other dispositions do: the deny still runs unless some exemption holds,
// whatever order the exemptions arrived in. IS TRUE keeps NULL closed.

// preparationExemptionAppendSQL appends one exemption arm to the installed
// preparation trigger, refusing any trigger shape other than the original.
func preparationExemptionAppendSQL(arm string) string {
	return `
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
 EXECUTE header || ' WHEN ((' || predicate || ') AND NOT ((` + strings.ReplaceAll(arm, "'", "''") + `) IS TRUE))' || execution_clause;
END
$preparation$;
`
}

// preparationOutputArm is the exemption one password output disposition
// grants: a first marker of its exact purpose moving to an erased generation.
func preparationOutputArm(purpose, cascade, generation string) string {
	return `OLD.purpose='` + purpose + `' AND OLD.` + cascade + ` IS NULL
  AND NEW.` + cascade + ` IS NOT NULL AND NEW.` + generation + ` IS NOT NULL`
}

const preparationReplaceMarker = "\nDROP TRIGGER identity_command_preparation_immutable ON identity.commands;"

// composingDisposition is legacy with its trailing whole-predicate
// replacement swapped for one appended arm. Every other statement stays
// byte-identical to the legacy step.
func composingDisposition(legacy, arm string) string {
	head, _, found := strings.Cut(legacy, preparationReplaceMarker)
	if !found || strings.Count(legacy, preparationReplaceMarker) != 1 {
		return ""
	}
	return head + preparationExemptionAppendSQL(arm)
}

var (
	signupOutputComposingSQL = composingDisposition(signupOutputDispositionSQL,
		preparationOutputArm(signupOutputPurpose, "signup_output_erased_cascade_id", "signup_output_erased_generation"))
	passwordChangeOutputComposingSQL = composingDisposition(passwordChangeOutputDispositionSQL,
		preparationOutputArm(passwordChangeOutputPurpose, "password_change_output_erased_cascade_id", "password_change_output_erased_generation"))
	passwordResetCompletionOutputComposingSQL = composingDisposition(passwordResetCompletionOutputDispositionSQL,
		preparationOutputArm(passwordResetCompletionOutputPurpose, "password_reset_output_erased_cascade_id", "password_reset_output_erased_generation"))
	phoneResetCompletionOutputComposingSQL = phoneResetWideningCheckSQL() + composingDisposition(phoneResetCompletionOutputDispositionSQL,
		preparationOutputArm(phoneResetCompletionOutputPurpose, "password_reset_output_erased_cascade_id", "password_reset_output_erased_generation")) +
		phoneResetKeepDeclarationSQL
)

// phoneResetWideningCheckSQL lets the phone step widen the password reset
// guard and shape only over one of the bodies known to precede it: the
// password reset step's own or the phone step's own, each with or without
// the reset completion declaration's profile widening. The phone step keeps
// a widening it found (phoneResetKeepDeclarationSQL). Any other installed
// body or shape is refused rather than replaced. phoneResetKnownGuardBodies
// lists the four accepted reset guard bodies.
func phoneResetKnownGuardBodies() []string {
	_, rest, _ := strings.Cut(passwordResetCompletionOutputDispositionTriggerSQL, "AS $$")
	body, _, _ := strings.Cut(rest, "$$;")
	// The phone step itself is rerunnable: its own widened body, before or
	// after the declaration widening, is also a known predecessor.
	_, phoneRest, _ := strings.Cut(resetCompletionOutputGuardBeforePurposeSQL+`OLD.purpose`+storedResetOutputPurposesSQL+resetCompletionOutputGuardAfterPurposeSQL, "AS $$")
	phoneBody, _, _ := strings.Cut(phoneRest, "$$;")
	declare := func(b string) string {
		return strings.Replace(b, resetDeclarationOldGuard, resetDeclarationNewGuard, 1)
	}
	return []string{body, declare(body), phoneBody, declare(phoneBody)}
}

func phoneResetWideningCheckSQL() string {
	known := phoneResetKnownGuardBodies()
	return `SET LOCAL lock_timeout='2s';
DO $phone_widening$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_class c ON c.oid='identity.commands'::pg_catalog.regclass
  WHERE p.oid='identity.guard_password_reset_output_disposition()'::pg_catalog.regprocedure
  AND p.proowner=c.relowner AND NOT p.prosecdef AND p.prokind='f'
  AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
  AND p.proconfig=ARRAY['search_path=pg_catalog'] AND p.prosrc IN (` + sqlLiteral(known[0]) + `,` + sqlLiteral(known[1]) + `,` + sqlLiteral(known[2]) + `,` + sqlLiteral(known[3]) + `))
 OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k
  WHERE k.conrelid='identity.commands'::pg_catalog.regclass AND k.conname='identity_password_reset_output_disposition_shape'
  AND strpos(pg_catalog.pg_get_constraintdef(k.oid),` + sqlLiteral("'"+passwordResetCompletionOutputPurpose+"'") + `)>0) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='unsupported installed password reset output disposition';
 END IF;
 PERFORM pg_catalog.set_config('identity.phone_reset_declared', CASE WHEN position(` + sqlLiteral(resetDeclarationNewGuard) + ` IN
  (SELECT p.prosrc FROM pg_catalog.pg_proc p WHERE p.oid='identity.guard_password_reset_output_disposition()'::pg_catalog.regprocedure))>0
  THEN 'on' ELSE 'off' END, true);
END
$phone_widening$;
`
}

const (
	resetDeclarationOldGuard = "AND OLD.preparation_profile=2 AND OLD.command_plan IS NOT NULL"
	resetDeclarationNewGuard = "AND OLD.preparation_profile IN (2,4) AND OLD.command_plan IS NOT NULL"
)

// phoneResetKeepDeclarationSQL restores the reset completion declaration's
// profile widening when the phone step found it installed, so the phone step
// never narrows a widened guard or shape: every order of the two converges
// on the same widened body.
const phoneResetKeepDeclarationSQL = `
DO $phone_keep_declaration$
DECLARE
 source text;
 shape text;
BEGIN
 IF pg_catalog.current_setting('identity.phone_reset_declared', true) IS DISTINCT FROM 'on' THEN
  RETURN;
 END IF;
 SELECT p.prosrc INTO source FROM pg_catalog.pg_proc p
 WHERE p.oid='identity.guard_password_reset_output_disposition()'::pg_catalog.regprocedure;
 IF (length(source)-length(replace(source,'` + resetDeclarationOldGuard + `','')))/length('` + resetDeclarationOldGuard + `')<>1 THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='unsupported phone-widened reset output guard';
 END IF;
 EXECUTE 'CREATE OR REPLACE FUNCTION identity.guard_password_reset_output_disposition() RETURNS trigger'
  || ' LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS '
  || quote_literal(replace(source,'` + resetDeclarationOldGuard + `','` + resetDeclarationNewGuard + `'));
 SELECT pg_catalog.pg_get_constraintdef(k.oid) INTO shape FROM pg_catalog.pg_constraint k
 WHERE k.conrelid='identity.commands'::pg_catalog.regclass AND k.conname='identity_password_reset_output_disposition_shape' AND k.contype='c';
 IF shape IS NULL OR (length(shape)-length(replace(shape,'(preparation_profile = 2)','')))/length('(preparation_profile = 2)')<>1 THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='unsupported phone-widened reset output shape';
 END IF;
 shape := replace(shape,'(preparation_profile = 2)','(preparation_profile = ANY (ARRAY[2, 4]))');
 IF right(shape,10)<>' NOT VALID' THEN
  shape := shape || ' NOT VALID';
 END IF;
 EXECUTE 'ALTER TABLE identity.commands DROP CONSTRAINT identity_password_reset_output_disposition_shape,'
  || ' ADD CONSTRAINT identity_password_reset_output_disposition_shape ' || shape;
END
$phone_keep_declaration$;
`

// sqlLiteral quotes s as a standard SQL string literal.
func sqlLiteral(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// UserAnonymizePasswordOutputLegacyLedger returns the original password
// output disposition steps (signup, password change, password reset, phone
// reset) at versions 1-8, exactly as a database that installed them before
// the composing forms records them. It exists only so a migration catalog can
// recognise such a ledger as already applied history. It must never be
// planned or run: those steps replace the whole preparation predicate and
// would drop every exemption installed before them. No production Reference
// or kernel code passes its result to a planner or runner, which
// TestPasswordOutputLegacyLedgerOnlyBuildsVariants enforces; tests may run it
// to reproduce a database an older runner left behind.
func UserAnonymizePasswordOutputLegacyLedger(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "user_anonymize_password_output_legacy_ledger"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sources := []struct {
		source migrations.Source
		name   string
		sql    string
	}{
		{UserAnonymizeSignupOutputMigrationSource{Version: 1, ValidationVersion: 2}, "identity_signup_output_disposition", signupOutputDispositionSQL},
		{UserAnonymizePasswordChangeOutputMigrationSource{Version: 3, ValidationVersion: 4}, "identity_password_change_output_disposition", passwordChangeOutputDispositionSQL},
		{UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 5, ValidationVersion: 6}, "identity_password_reset_output_disposition", passwordResetCompletionOutputDispositionSQL},
		{UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 7, ValidationVersion: 8}, "identity_phone_reset_output_disposition", phoneResetCompletionOutputDispositionSQL},
	}
	ledger := make([]migrations.Migration, 0, 8)
	for _, s := range sources {
		pair, err := s.source.Load(ctx)
		if err != nil {
			return nil, err
		}
		if len(pair) != 2 {
			return nil, identity.UnavailableError{}
		}
		// The validation step is unchanged; only the expansion differs.
		legacy, err := migrations.NewMigration(pair[0].Version(), s.name, migrations.TransactionModeDefault, s.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		ledger = append(ledger, legacy, pair[1])
	}
	return ledger, nil
}

// composingPreparationStep names the composing form a prerequisite check
// also accepts in place of a legacy password output disposition, so a base
// history installed with either form satisfies the same prerequisite.
func composingPreparationStep(legacy string) (struct{ name, sql string }, bool) {
	switch legacy {
	case "identity_signup_output_disposition":
		return struct{ name, sql string }{"identity_signup_output_disposition_composing", signupOutputComposingSQL}, true
	case "identity_password_change_output_disposition":
		return struct{ name, sql string }{"identity_password_change_output_disposition_composing", passwordChangeOutputComposingSQL}, true
	}
	return struct{ name, sql string }{}, false
}
