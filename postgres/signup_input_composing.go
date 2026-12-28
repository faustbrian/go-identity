package postgres

import (
	"context"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// The original signup input step replaced the whole
// request_key_mapping_preparation_guard predicate with one that excludes only
// the password change and signup routes. Installed after an input disposition
// that appends its own route exclusion (MFA, request key expiry, first
// password set, phone reset request), it would drop that exclusion. The
// composing step appends its own exclusion the way those dispositions do, so
// it may run before or after them, and it refuses to run over any existing
// signup input object instead of replacing it.

const signupInputComposingName = "identity_signup_input_disposition_composing"

// signupInputPiece returns the text of signupInputDispositionSQL from the
// start marker through the end marker, or "" unless each occurs exactly once.
// The composing source refuses to load while any piece is empty.
func signupInputPiece(start, end string) string {
	if strings.Count(signupInputDispositionSQL, start) != 1 {
		return ""
	}
	_, rest, _ := strings.Cut(signupInputDispositionSQL, start)
	if strings.Count(rest, end) != 1 {
		return ""
	}
	piece, _, _ := strings.Cut(rest, end)
	return start + piece + end
}

func signupInputComposingPiecesFound() bool {
	return signupInputStorageSQL != "" && signupInputFunctionSQL != "" && signupInputTriggerSQL != "" && signupInputGuardBody != ""
}

var (
	signupInputStorageSQL  = signupInputPiece("ALTER TABLE identity.request_key_mappings\n ADD COLUMN signup_input_recovery_ciphertext", "NOT VALID;")
	signupInputFunctionSQL = signupInputPiece("CREATE FUNCTION identity.guard_signup_input_disposition()", "\n$$;")
	signupInputTriggerSQL  = signupInputPiece("CREATE TRIGGER request_key_mapping_signup_guard", "identity.guard_signup_input_disposition();")
	signupInputGuardBody   = func() string {
		_, rest, _ := strings.Cut(signupInputFunctionSQL, "AS $$")
		body, _, _ := strings.Cut(rest, "$$;")
		return body
	}()
	signupInputComposingSQL = signupInputComposingDispositionSQL()
)

func signupInputComposingDispositionSQL() string {
	// Doubled for a literal inside the dynamic EXECUTE string.
	route := "''" + signupOutputPurpose + "''"
	return `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE identity.request_key_mappings IN ACCESS EXCLUSIVE MODE;
DO $identity_signup_input_composing$
DECLARE
 present integer;
 definition text;
 header text;
 predicate text;
 when_at integer;
 execution_clause constant text := ' EXECUTE FUNCTION identity.scim_standalone_preparation_guard()';
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='identity.request_key_mappings'::pg_catalog.regclass AND contype='c' AND convalidated
  AND conname='identity_request_preparation_disposition_shape') THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='request preparation disposition guard is not validated';
 END IF;
 SELECT
  (EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid='identity.request_key_mappings'::pg_catalog.regclass
    AND attname='signup_input_recovery_ciphertext' AND NOT attisdropped))::integer
  + (EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='identity.request_key_mappings'::pg_catalog.regclass
    AND conname='identity_signup_input_recovery_shape'))::integer
  + (pg_catalog.to_regprocedure('identity.guard_signup_input_disposition()') IS NOT NULL)::integer
  + (EXISTS (SELECT 1 FROM pg_catalog.pg_trigger WHERE tgrelid='identity.request_key_mappings'::pg_catalog.regclass
    AND tgname='request_key_mapping_signup_guard'))::integer
 INTO present;
 IF present<>0 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='signup input disposition is already installed';
 END IF;
 EXECUTE ` + sqlLiteral(signupInputStorageSQL) + `;
 EXECUTE ` + sqlLiteral(signupInputFunctionSQL) + `;
 -- Preserve the installed predicate and every sibling route exclusion.
 SELECT pg_catalog.pg_get_triggerdef(t.oid) INTO definition
 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid='identity.request_key_mappings'::pg_catalog.regclass AND t.tgname='request_key_mapping_preparation_guard';
 IF definition IS NULL OR right(definition,length(execution_clause))<>execution_clause THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unsupported installed request preparation guard';
 END IF;
 header := left(definition,length(definition)-length(execution_clause));
 when_at := strpos(header,' WHEN (');
 IF when_at=0 OR right(header,1)<>')' THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unsupported installed request preparation predicate';
 END IF;
 predicate := substring(header FROM when_at+7 FOR length(header)-when_at-7);
 header := left(header,when_at-1);
 EXECUTE 'DROP TRIGGER request_key_mapping_preparation_guard ON identity.request_key_mappings';
 EXECUTE header || ' WHEN ((' || predicate || ') AND OLD.route_id <> ` + route + `)' || execution_clause;
 EXECUTE ` + sqlLiteral(signupInputTriggerSQL) + `;
END
$identity_signup_input_composing$;`
}

// UserAnonymizeSignupInputLegacyStep returns the original signup input step,
// exactly as a database that installed it in the shared request preparation
// disposition history records it. It exists only so a migration catalog can
// recognise such a ledger as already applied history. It must never be
// planned or run: that step replaces the whole request preparation predicate
// and would drop every route exclusion installed before it.
func UserAnonymizeSignupInputLegacyStep(ctx context.Context, version migrations.Version) (migrations.Migration, error) {
	if ctx == nil || version == 0 {
		return migrations.Migration{}, identity.InvalidInputError{Field: "user_anonymize_signup_input_legacy_step"}
	}
	if err := ctx.Err(); err != nil {
		return migrations.Migration{}, err
	}
	step, err := migrations.NewMigration(version, "identity_signup_input_disposition", migrations.TransactionModeDefault, signupInputDispositionSQL, "")
	if err != nil {
		return migrations.Migration{}, identity.UnavailableError{}
	}
	return step, nil
}
