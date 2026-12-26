package postgres

import (
	"context"
	"math"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// UserAnonymizeResetCompletionDeclarationMigrationSource lets anonymization
// erase the output of a reset completion that retained its declaration
// (preparation profile 4, CoordinatorConfig.RetainResetCompletionDeclarations).
// Where the reset output disposition guard and shape are installed, it widens
// them from profile 2 to profiles 2 and 4, keeping every installed purpose
// and other predicate; where they are not, it only requires the retained
// declaration column. It is idempotent: an already widened guard and shape
// are left as they are. Because each selected reset output step reinstalls
// the profile-2 guard, install one copy after CounterPreparationMigrationSource
// and one after each selected reset output history, so a later selection is
// widened again. Once a profile-4 output has been erased, a later reset
// output step's validation fails against its reinstalled profile-2 shape, so
// a copy's first step must run between that step's expansion and its
// validation. A runner that applies a whole history at a time (Reference
// applies one namespace at a time) can stop at that validation; readiness
// then reports reset_declaration_retention_lost. To recover, execute this
// source's first step (Load(ctx)[0].UpSQL()) once against the database in a
// single transaction (BEGIN ... COMMIT, or psql --single-transaction), so
// its lock timeout and table lock apply; it records no ledger row and is
// idempotent. Then retry the stopped selection: the validation passes and the copy that follows runs as
// a no-op expansion and its validation. The first step adds the shape NOT
// VALID; the second validates it separately. Neither changes earlier
// migration bytes or erases data.
type UserAnonymizeResetCompletionDeclarationMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load returns the guard and shape rewrite and its separate validation.
func (s UserAnonymizeResetCompletionDeclarationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_reset_completion_declaration_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_reset_completion_declaration_output", migrations.TransactionModeDefault, resetCompletionDeclarationOutputSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_reset_completion_declaration_output_validate", migrations.TransactionModeDefault, resetCompletionDeclarationValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

// The installed guard and shape differ only in their purpose list, which
// depends on the selected reset output steps. Rewrite exactly the one profile
// predicate in each, leave an already widened one alone and refuse any other
// installed form.
const resetCompletionDeclarationOutputSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE identity.commands IN ACCESS EXCLUSIVE MODE;
DO $identity_reset_completion_declaration_output$
DECLARE
 source text;
 shape text;
 old_guard constant text := 'AND OLD.preparation_profile=2 AND OLD.command_plan IS NOT NULL';
 new_guard constant text := 'AND OLD.preparation_profile IN (2,4) AND OLD.command_plan IS NOT NULL';
 old_shape constant text := '(preparation_profile = 2)';
 new_shape constant text := '(preparation_profile = ANY (ARRAY[2, 4]))';
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
  WHERE attrelid='identity.commands'::pg_catalog.regclass AND attname='preparation_declaration' AND NOT attisdropped) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='retained preparation declarations must be installed';
 END IF;
 SELECT p.prosrc INTO source FROM pg_catalog.pg_proc p
 WHERE p.oid=pg_catalog.to_regprocedure('identity.guard_password_reset_output_disposition()');
 IF source IS NOT NULL THEN
  IF (length(source)-length(replace(source,old_guard,'')))/length(old_guard)=1 AND position(new_guard IN source)=0 THEN
   EXECUTE 'CREATE OR REPLACE FUNCTION identity.guard_password_reset_output_disposition() RETURNS trigger'
    || ' LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS '
    || quote_literal(replace(source,old_guard,new_guard));
  ELSIF position(old_guard IN source)>0 OR (length(source)-length(replace(source,new_guard,'')))/length(new_guard)<>1 THEN
   RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unsupported installed reset output guard';
  END IF;
 END IF;
 SELECT pg_catalog.pg_get_constraintdef(k.oid) INTO shape FROM pg_catalog.pg_constraint k
 WHERE k.conrelid='identity.commands'::pg_catalog.regclass AND k.conname='identity_password_reset_output_disposition_shape' AND k.contype='c';
 IF shape IS NOT NULL THEN
  IF (length(shape)-length(replace(shape,old_shape,'')))/length(old_shape)=1 AND position(new_shape IN shape)=0 THEN
   shape := replace(shape,old_shape,new_shape);
   IF right(shape,10)<>' NOT VALID' THEN
    shape := shape || ' NOT VALID';
   END IF;
   EXECUTE 'ALTER TABLE identity.commands DROP CONSTRAINT identity_password_reset_output_disposition_shape,'
    || ' ADD CONSTRAINT identity_password_reset_output_disposition_shape ' || shape;
  ELSIF position(old_shape IN shape)>0 OR (length(shape)-length(replace(shape,new_shape,'')))/length(new_shape)<>1 THEN
   RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='unsupported installed reset output shape';
  END IF;
 END IF;
END
$identity_reset_completion_declaration_output$;`

const resetCompletionDeclarationValidateSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
DO $identity_reset_completion_declaration_validate$
BEGIN
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='identity.commands'::pg_catalog.regclass
  AND conname='identity_password_reset_output_disposition_shape' AND contype='c' AND NOT convalidated) THEN
  ALTER TABLE identity.commands VALIDATE CONSTRAINT identity_password_reset_output_disposition_shape;
 END IF;
END
$identity_reset_completion_declaration_validate$;`

// RequireResetCompletionDeclarationRetention reports ForbiddenError unless
// the retained declaration column exists and the installed reset output guard
// and shape accept profile 4. Call it at composition before setting
// CoordinatorConfig.RetainResetCompletionDeclarations.
func RequireResetCompletionDeclarationRetention(ctx context.Context, pool *database.Pool) error {
	if ctx == nil || pool == nil {
		return identity.InvalidInputError{Field: "reset_completion_declaration_retention"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var ready bool
	if err := pool.Raw().QueryRow(call, resetCompletionDeclarationLiveSQL).Scan(&ready); err != nil || call.Err() != nil {
		return readFailure(call, err)
	}
	if !ready {
		return identity.ForbiddenError{}
	}
	return nil
}

// Ready when the declaration column exists, an installed reset output guard
// and shape, if any, accept profile 4, and bytea values read as hex, which
// the schema-tolerant declaration read decodes.
const resetCompletionDeclarationLiveSQL = `SELECT current_setting('bytea_output')='hex'
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid='identity.commands'::pg_catalog.regclass AND attname='preparation_declaration' AND NOT attisdropped)
 AND COALESCE((SELECT position('AND OLD.preparation_profile IN (2,4) AND OLD.command_plan IS NOT NULL' IN p.prosrc)>0
  AND position('AND OLD.preparation_profile=2 AND OLD.command_plan' IN p.prosrc)=0
  FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure('identity.guard_password_reset_output_disposition()')),true)
 AND COALESCE((SELECT position('(preparation_profile = ANY (ARRAY[2, 4]))' IN pg_catalog.pg_get_constraintdef(k.oid))>0
  FROM pg_catalog.pg_constraint k WHERE k.conrelid='identity.commands'::pg_catalog.regclass
  AND k.conname='identity_password_reset_output_disposition_shape' AND k.contype='c'),true)`
