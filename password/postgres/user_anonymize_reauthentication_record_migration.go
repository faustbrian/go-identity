package passwordpostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeReauthenticationRecordMigrationSource adds opt-in disposition of
// the signed original password verification payload. Original command keys,
// normal and optional unlink consumption evidence, foreign keys and indexes
// remain unchanged. Base retains authentic native history, optionally followed
// by complete selected signin and MFA-primary disposition/discovery suffixes.
//
// Allocate three permanent ordered versions after Base. Add preserves the
// existing nonnullable guard, Validate scans separately, and Cutover checks the
// exact validated shape and active irreversible guards before permitting NULL.
// No phase rewrites retained rows. Install every phase before enabling the
// separate disposition writer; disable that writer on code rollback and retain
// this forward-only schema. Ordinary canonical inserts and one-use native
// consumption remain supported throughout the rollout.
type UserAnonymizeReauthenticationRecordMigrationSource struct {
	Base                                        migrations.Source
	AddVersion, ValidateVersion, CutoverVersion migrations.Version
}

var _ migrations.Source = UserAnonymizeReauthenticationRecordMigrationSource{}

// Load supplies caller-owned immutable migration history without I/O. Invalid,
// partial, unknown or changed predecessors return no executable phases; context
// and base-source errors retain their classification. This grants no erasure,
// retention, original-result recovery or consumer-acknowledgement authority.
func (s UserAnonymizeReauthenticationRecordMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Base == nil || s.AddVersion == 0 || s.ValidateVersion <= s.AddVersion ||
		s.CutoverVersion <= s.ValidateVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, password.ErrPasswordWork
	}
	base := reflect.ValueOf(s.Base)
	switch base.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if base.IsNil() {
			return nil, password.ErrPasswordWork
		}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	valid := validUserAnonymizeReauthenticationRecordPredecessors(ctx, history, s.AddVersion)
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	if !valid {
		return nil, password.ErrPasswordWork
	}
	result := append([]migrations.Migration(nil), history...)
	versions := [...]migrations.Version{s.AddVersion, s.ValidateVersion, s.CutoverVersion}
	for i, step := range userAnonymizeReauthenticationRecordPhases() {
		migration, err := migrations.NewMigration(versions[i], step.name, migrations.TransactionModeDefault, step.sql, "")
		if err != nil {
			return nil, password.ErrPasswordWork
		}
		result = append(result, migration)
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

// Keep the published migration identity and later predecessor verification
// tied to the same immutable name, mode and SQL.
func userAnonymizeReauthenticationRecordPhases() [3]struct{ name, sql string } {
	return [3]struct{ name, sql string }{
		{"identity_password_user_anonymize_reauthentication_record_add", userAnonymizeReauthenticationRecordAddSQL},
		{"identity_password_user_anonymize_reauthentication_record_validate", userAnonymizeReauthenticationRecordValidateSQL},
		{"identity_password_user_anonymize_reauthentication_record_cutover", userAnonymizeReauthenticationRecordCutoverSQL},
	}
}

func validUserAnonymizeReauthenticationRecordPredecessors(ctx context.Context, history []migrations.Migration, before migrations.Version) bool {
	if len(history) == 0 || len(history) > migrations.MaxMigrationFiles-3 {
		return false
	}
	last := history[len(history)-1]
	if last.Name() == "identity_password_user_anonymize_mfa_primary_origins_index" {
		expected, err := migrations.NewMigration(last.Version(), last.Name(), migrations.TransactionModeNone, userAnonymizeMFAPrimaryOriginsIndexSQL, "")
		return err == nil && last == expected && last.Version() < before &&
			validUserAnonymizeMFAPrimaryOriginsPredecessors(ctx, history[:len(history)-1], last.Version())
	}
	phases := userAnonymizeMFAPrimaryRecordPhases()
	if last.Name() == phases[len(phases)-1].name {
		return validUserAnonymizeMFAPrimaryOriginsPredecessors(ctx, history, before)
	}
	return validUserAnonymizeMFAPrimaryRecordPredecessors(ctx, history, before)
}

// Match the existing credentials disposition tuple and its approved bounds.
// identity.version supplies the positive uint64 generation and retention bounds.
const userAnonymizeReauthenticationRecordShapeSQL = `(
 (record IS NOT NULL AND octet_length(record) BETWEEN 1 AND 32768
  AND num_nonnulls(erased_cascade_id,erased_generation,erased_contract_version,erased_contract_fingerprint,erased_retention_policy_version)=0)
 OR (record IS NULL
  AND num_nonnulls(erased_cascade_id,erased_generation,erased_contract_version,erased_contract_fingerprint,erased_retention_policy_version)=5
  AND erased_cascade_id ~ '^[A-Za-z0-9_-]{22}$'
  AND erased_contract_version BETWEEN 1 AND 4294967295
  AND octet_length(erased_contract_fingerprint)=32
  AND erased_contract_fingerprint<>decode(repeat('00',32),'hex'))
)`

// Existing proof consumption is still the native one-use operation. Each
// allowed consumption transition leaves every other physical column untouched.
// Disposition freezes the whole row except the payload and its exact marker,
// including independently selected unlink consumption and future custody fields.
const userAnonymizeReauthenticationRecordGuardBodySQL = `
BEGIN
 IF TG_OP='DELETE' OR TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION 'immutable password reauthentication custody' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.record IS NOT NULL AND num_nonnulls(NEW.erased_cascade_id,NEW.erased_generation,
    NEW.erased_contract_version,NEW.erased_contract_fingerprint,NEW.erased_retention_policy_version)=0 THEN
   RETURN NEW;
  END IF;
  RAISE EXCEPTION 'password reauthentication requires original payload' USING ERRCODE='23514';
 END IF;
 IF OLD.record IS NOT NULL AND NEW.record IS NOT NULL THEN
  IF num_nonnulls(OLD.consumed_command_id,OLD.consumed_purpose,OLD.consumed_at)=0
   AND num_nonnulls(NEW.consumed_command_id,NEW.consumed_purpose,NEW.consumed_at)=3
   AND (to_jsonb(NEW)-ARRAY['consumed_command_id','consumed_purpose','consumed_at'])
    IS NOT DISTINCT FROM (to_jsonb(OLD)-ARRAY['consumed_command_id','consumed_purpose','consumed_at']) THEN
   RETURN NEW;
  END IF;
  IF (to_jsonb(OLD)->>'unlink_consumed_command_id') IS NULL
   AND (to_jsonb(OLD)->>'unlink_consumed_purpose') IS NULL
   AND (to_jsonb(OLD)->>'unlink_consumed_at') IS NULL
   AND (to_jsonb(NEW)->>'unlink_consumed_command_id') IS NOT NULL
   AND (to_jsonb(NEW)->>'unlink_consumed_purpose') IS NOT NULL
   AND (to_jsonb(NEW)->>'unlink_consumed_at') IS NOT NULL
   AND (to_jsonb(NEW)-ARRAY['unlink_consumed_command_id','unlink_consumed_purpose','unlink_consumed_at'])
    IS NOT DISTINCT FROM (to_jsonb(OLD)-ARRAY['unlink_consumed_command_id','unlink_consumed_purpose','unlink_consumed_at']) THEN
   RETURN NEW;
  END IF;
 END IF;
 IF OLD.record IS NULL OR NEW.record IS NOT NULL OR num_nonnulls(OLD.erased_cascade_id,OLD.erased_generation,
    OLD.erased_contract_version,OLD.erased_contract_fingerprint,OLD.erased_retention_policy_version)<>0 OR
   (to_jsonb(NEW)-ARRAY['record','erased_cascade_id','erased_generation','erased_contract_version','erased_contract_fingerprint','erased_retention_policy_version'])
    IS DISTINCT FROM
   (to_jsonb(OLD)-ARRAY['record','erased_cascade_id','erased_generation','erased_contract_version','erased_contract_fingerprint','erased_retention_policy_version']) THEN
  RAISE EXCEPTION 'irreversible password reauthentication disposition' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
`

// The original NOT NULL and length check remain live throughout Add/Validate.
// A metadata-only preflight refuses an already-nullable physical predecessor.
const userAnonymizeReauthenticationRecordAddSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity_password.reauthentication_records IN ACCESS EXCLUSIVE MODE;
DO $identity_password_reauthentication_record_add$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
  WHERE attrelid='identity_password.reauthentication_records'::pg_catalog.regclass
  AND attname='record' AND NOT attisdropped AND attnotnull) THEN
  RAISE EXCEPTION 'password reauthentication record predecessor is nullable' USING ERRCODE='55000';
 END IF;
END
$identity_password_reauthentication_record_add$;
ALTER TABLE identity_password.reauthentication_records
 ADD COLUMN erased_cascade_id text COLLATE "C",
 ADD COLUMN erased_generation identity.version,
 ADD COLUMN erased_contract_version bigint,
 ADD COLUMN erased_contract_fingerprint bytea,
 ADD COLUMN erased_retention_policy_version identity.version,
 ADD CONSTRAINT reauthentication_records_user_anonymize_payload CHECK ` + userAnonymizeReauthenticationRecordShapeSQL + ` NOT VALID;
CREATE FUNCTION identity_password.guard_reauthentication_record_disposition() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$` + userAnonymizeReauthenticationRecordGuardBodySQL + `$guard$;
CREATE TRIGGER reauthentication_record_disposition_guard BEFORE INSERT OR UPDATE OR DELETE
 ON identity_password.reauthentication_records FOR EACH ROW EXECUTE FUNCTION identity_password.guard_reauthentication_record_disposition();
CREATE TRIGGER reauthentication_record_disposition_no_truncate BEFORE TRUNCATE
 ON identity_password.reauthentication_records FOR EACH STATEMENT EXECUTE FUNCTION identity_password.guard_reauthentication_record_disposition();`

const userAnonymizeReauthenticationRecordValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity_password.reauthentication_records VALIDATE CONSTRAINT reauthentication_records_user_anonymize_payload;`

// Like the consumption migration, use an empty transaction-local relation only
// to let PostgreSQL deparse its own expected constraint. It stores no records or
// progress. The short exclusive lock covers catalog checks and metadata cutover,
// not the earlier validation scan or a rewrite of retained signed payloads.
const userAnonymizeReauthenticationRecordCutoverSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity_password.reauthentication_records IN ACCESS EXCLUSIVE MODE;
CREATE TEMP TABLE identity_password_reauthentication_shape (
 record bytea,
 erased_cascade_id text COLLATE "C",
 erased_generation identity.version,
 erased_contract_version bigint,
 erased_contract_fingerprint bytea,
 erased_retention_policy_version identity.version,
 CONSTRAINT expected_payload CHECK ` + userAnonymizeReauthenticationRecordShapeSQL + `
) ON COMMIT DROP;
DO $identity_password_reauthentication_record_cutover$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint actual
  JOIN pg_catalog.pg_constraint expected
   ON expected.conrelid='pg_temp.identity_password_reauthentication_shape'::pg_catalog.regclass AND expected.conname='expected_payload'
  WHERE actual.conrelid='identity_password.reauthentication_records'::pg_catalog.regclass
  AND actual.conname='reauthentication_records_user_anonymize_payload' AND actual.contype='c' AND actual.convalidated
  AND pg_catalog.pg_get_expr(actual.conbin,actual.conrelid)=pg_catalog.pg_get_expr(expected.conbin,expected.conrelid))
 OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
  WHERE p.oid=pg_catalog.to_regprocedure('identity_password.guard_reauthentication_record_disposition()')
  AND NOT p.prosecdef AND p.provolatile='v' AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog']
  AND p.prosrc=$expected_guard$` + userAnonymizeReauthenticationRecordGuardBodySQL + `$expected_guard$)
 OR EXISTS (SELECT 1 FROM (VALUES
  ('reauthentication_record_disposition_guard',31),('reauthentication_record_disposition_no_truncate',34)
 ) required(name,kind) WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid='identity_password.reauthentication_records'::pg_catalog.regclass AND t.tgname=required.name
  AND t.tgfoid=pg_catalog.to_regprocedure('identity_password.guard_reauthentication_record_disposition()')
  AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=required.kind AND t.tgqual IS NULL AND t.tgnargs=0
  AND t.tgattr=''::pg_catalog.int2vector AND t.tgparentid=0 AND t.tgconstraint=0)) THEN
  RAISE EXCEPTION 'password reauthentication record erasure guard is not validated' USING ERRCODE='55000';
 END IF;
END
$identity_password_reauthentication_record_cutover$;
ALTER TABLE identity_password.reauthentication_records
 ALTER COLUMN record DROP NOT NULL,
 DROP CONSTRAINT reauthentication_records_record_check;`
