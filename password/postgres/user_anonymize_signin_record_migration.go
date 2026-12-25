package passwordpostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeSigninRecordMigrationSource adds opt-in payload disposition to
// completed password, username and phone-password sign-in records. It preserves
// each original proof ID, tenant, user, command, purpose, key and foreign key.
// Base must retain authentic native password history, including any complete
// material/consumption and supported origin-index suffixes already selected.
// To select discovery in the same history, add its concurrent origin index
// before this source. Exact-ID disposal can be installed without discovery.
//
// Allocate three permanent ordered versions after Base. Add retains the old
// nonnullable payload guard, Validate scans separately, and Cutover checks the
// exact validated shape and active one-way guard before permitting NULL. No
// phase rewrites an existing row. Existing readers and canonical inserts remain
// usable until a separately enabled native writer disposes an admitted record.
// Disable that writer on code rollback and retain this forward-only schema.
type UserAnonymizeSigninRecordMigrationSource struct {
	Base                                        migrations.Source
	AddVersion, ValidateVersion, CutoverVersion migrations.Version
}

var _ migrations.Source = UserAnonymizeSigninRecordMigrationSource{}

// Load supplies caller-owned immutable migration history without I/O. Invalid,
// partial, unknown or changed predecessors return no executable phases; context
// and base-source errors retain their classification. This grants no erasure,
// retention, original-result recovery or consumer-acknowledgement authority.
func (s UserAnonymizeSigninRecordMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	valid := validUserAnonymizeSigninRecordPredecessors(ctx, history, s.AddVersion)
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	if !valid {
		return nil, password.ErrPasswordWork
	}
	result := append([]migrations.Migration(nil), history...)
	versions := [...]migrations.Version{s.AddVersion, s.ValidateVersion, s.CutoverVersion}
	for i, step := range userAnonymizeSigninRecordPhases() {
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
func userAnonymizeSigninRecordPhases() [3]struct{ name, sql string } {
	return [3]struct{ name, sql string }{
		{"identity_password_user_anonymize_signin_record_add", userAnonymizeSigninRecordAddSQL},
		{"identity_password_user_anonymize_signin_record_validate", userAnonymizeSigninRecordValidateSQL},
		{"identity_password_user_anonymize_signin_record_cutover", userAnonymizeSigninRecordCutoverSQL},
	}
}

func validUserAnonymizeSigninRecordPredecessors(ctx context.Context, history []migrations.Migration, before migrations.Version) bool {
	if len(history) == 0 || len(history) > migrations.MaxMigrationFiles-3 {
		return false
	}
	last := history[len(history)-1]
	if last.Name() != "identity_password_user_anonymize_signin_record_origins_index" {
		return validSigninRecordOriginPredecessors(ctx, history, before)
	}
	expected, err := migrations.NewMigration(last.Version(), last.Name(), migrations.TransactionModeNone, userAnonymizeSigninRecordOriginsIndexSQL, "")
	return err == nil && last == expected && last.Version() < before &&
		validSigninRecordOriginPredecessors(ctx, history[:len(history)-1], last.Version())
}

// Match the existing credentials disposition tuple and its approved bounds.
// identity.version supplies the positive uint64 generation and retention bounds.
const userAnonymizeSigninRecordShapeSQL = `(
 (record IS NOT NULL AND octet_length(record) BETWEEN 1 AND 32768
  AND num_nonnulls(erased_cascade_id,erased_generation,erased_contract_version,erased_contract_fingerprint,erased_retention_policy_version)=0)
 OR (record IS NULL
  AND num_nonnulls(erased_cascade_id,erased_generation,erased_contract_version,erased_contract_fingerprint,erased_retention_policy_version)=5
  AND erased_cascade_id ~ '^[A-Za-z0-9_-]{22}$'
  AND erased_contract_version BETWEEN 1 AND 4294967295
  AND octet_length(erased_contract_fingerprint)=32
  AND erased_contract_fingerprint<>decode(repeat('00',32),'hex'))
)`

// No native writer updates completed signed records. Preserve that custody:
// only one retained-payload-to-disposition transition is newly admitted. Exact
// retries inspect their existing marker instead of rewriting this immutable row.
const userAnonymizeSigninRecordGuardBodySQL = `
BEGIN
 IF TG_OP='DELETE' OR TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION 'immutable password signin record custody' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.record IS NOT NULL AND num_nonnulls(NEW.erased_cascade_id,NEW.erased_generation,
    NEW.erased_contract_version,NEW.erased_contract_fingerprint,NEW.erased_retention_policy_version)=0 THEN
   RETURN NEW;
  END IF;
  RAISE EXCEPTION 'password signin record requires original payload' USING ERRCODE='23514';
 END IF;
 IF OLD.record IS NULL OR NEW.record IS NOT NULL OR num_nonnulls(OLD.erased_cascade_id,OLD.erased_generation,
    OLD.erased_contract_version,OLD.erased_contract_fingerprint,OLD.erased_retention_policy_version)<>0 OR
    ROW(NEW.proof_id,NEW.tenant_id,NEW.user_id,NEW.command_id,NEW.purpose)
    IS DISTINCT FROM ROW(OLD.proof_id,OLD.tenant_id,OLD.user_id,OLD.command_id,OLD.purpose) THEN
  RAISE EXCEPTION 'irreversible password signin record disposition' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
`

// The original NOT NULL and length check remain live throughout Add/Validate.
// A metadata-only preflight refuses an already-nullable physical predecessor.
const userAnonymizeSigninRecordAddSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity_password.signin_records IN ACCESS EXCLUSIVE MODE;
DO $identity_password_signin_record_add$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
  WHERE attrelid='identity_password.signin_records'::pg_catalog.regclass
  AND attname='record' AND NOT attisdropped AND attnotnull) THEN
  RAISE EXCEPTION 'password signin record predecessor is nullable' USING ERRCODE='55000';
 END IF;
END
$identity_password_signin_record_add$;
ALTER TABLE identity_password.signin_records
 ADD COLUMN erased_cascade_id text COLLATE "C",
 ADD COLUMN erased_generation identity.version,
 ADD COLUMN erased_contract_version bigint,
 ADD COLUMN erased_contract_fingerprint bytea,
 ADD COLUMN erased_retention_policy_version identity.version,
 ADD CONSTRAINT signin_records_user_anonymize_payload CHECK ` + userAnonymizeSigninRecordShapeSQL + ` NOT VALID;
CREATE FUNCTION identity_password.guard_signin_record_disposition() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$` + userAnonymizeSigninRecordGuardBodySQL + `$guard$;
CREATE TRIGGER signin_record_disposition_guard BEFORE INSERT OR UPDATE OR DELETE
 ON identity_password.signin_records FOR EACH ROW EXECUTE FUNCTION identity_password.guard_signin_record_disposition();
CREATE TRIGGER signin_record_disposition_no_truncate BEFORE TRUNCATE
 ON identity_password.signin_records FOR EACH STATEMENT EXECUTE FUNCTION identity_password.guard_signin_record_disposition();`

const userAnonymizeSigninRecordValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity_password.signin_records VALIDATE CONSTRAINT signin_records_user_anonymize_payload;`

// Like the consumption migration, use an empty transaction-local relation only
// to let PostgreSQL deparse its own expected constraint. It stores no records or
// progress. The short exclusive lock covers catalog checks and metadata cutover,
// not the earlier validation scan or a rewrite of retained signed payloads.
const userAnonymizeSigninRecordCutoverSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity_password.signin_records IN ACCESS EXCLUSIVE MODE;
CREATE TEMP TABLE identity_password_signin_record_shape (
 record bytea,
 erased_cascade_id text COLLATE "C",
 erased_generation identity.version,
 erased_contract_version bigint,
 erased_contract_fingerprint bytea,
 erased_retention_policy_version identity.version,
 CONSTRAINT expected_payload CHECK ` + userAnonymizeSigninRecordShapeSQL + `
) ON COMMIT DROP;
DO $identity_password_signin_record_cutover$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint actual
  JOIN pg_catalog.pg_constraint expected
   ON expected.conrelid='pg_temp.identity_password_signin_record_shape'::pg_catalog.regclass AND expected.conname='expected_payload'
  WHERE actual.conrelid='identity_password.signin_records'::pg_catalog.regclass
  AND actual.conname='signin_records_user_anonymize_payload' AND actual.contype='c' AND actual.convalidated
  AND pg_catalog.pg_get_expr(actual.conbin,actual.conrelid)=pg_catalog.pg_get_expr(expected.conbin,expected.conrelid))
 OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
  WHERE p.oid=pg_catalog.to_regprocedure('identity_password.guard_signin_record_disposition()')
  AND NOT p.prosecdef AND p.provolatile='v' AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog']
  AND p.prosrc=$expected_guard$` + userAnonymizeSigninRecordGuardBodySQL + `$expected_guard$)
 OR EXISTS (SELECT 1 FROM (VALUES
  ('signin_record_disposition_guard',31),('signin_record_disposition_no_truncate',34)
 ) required(name,kind) WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid='identity_password.signin_records'::pg_catalog.regclass AND t.tgname=required.name
  AND t.tgfoid=pg_catalog.to_regprocedure('identity_password.guard_signin_record_disposition()')
  AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=required.kind AND t.tgqual IS NULL AND t.tgnargs=0
  AND t.tgattr=''::pg_catalog.int2vector AND t.tgparentid=0 AND t.tgconstraint=0)) THEN
  RAISE EXCEPTION 'password signin record erasure guard is not validated' USING ERRCODE='55000';
 END IF;
END
$identity_password_signin_record_cutover$;
ALTER TABLE identity_password.signin_records
 ALTER COLUMN record DROP NOT NULL,
 DROP CONSTRAINT signin_records_record_check;`
