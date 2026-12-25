package passwordpostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMFAPrimaryRecordMigrationSource adds opt-in payload disposition
// to the existing non-final password, username and phone-password MFA primary
// records. The original digest, proof, tenant, user, command and purpose remain
// immutable; no child, continuation, original outcome, key or foreign key changes.
// Base must retain authentic committed native password history and any complete
// selected material/consumption or supported origin-index suffixes. A complete
// previously selected completed-signin disposition may precede this source.
//
// Allocate three permanent ordered versions after Base. Add preserves the old
// NOT NULL/length guard, Validate scans separately, and Cutover requires the
// exact validated shape and active one-way guards before permitting NULL. No
// phase rewrites an existing record. Existing canonical inserts remain usable.
// Install all phases before selecting a separately authorized native writer;
// disable that writer on code rollback and retain this forward-only schema.
type UserAnonymizeMFAPrimaryRecordMigrationSource struct {
	Base                                        migrations.Source
	AddVersion, ValidateVersion, CutoverVersion migrations.Version
}

var _ migrations.Source = UserAnonymizeMFAPrimaryRecordMigrationSource{}

// Load supplies caller-owned immutable migration history without I/O. Invalid,
// incomplete or changed predecessors return no executable phases. Base/context
// errors retain their classification. This source grants no retention, erasure,
// proof, recovery, continuation or consumer-acknowledgement authority.
func (s UserAnonymizeMFAPrimaryRecordMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	valid := validUserAnonymizeMFAPrimaryRecordPredecessors(ctx, history, s.AddVersion)
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	if !valid {
		return nil, password.ErrPasswordWork
	}
	result := append([]migrations.Migration(nil), history...)
	versions := [...]migrations.Version{s.AddVersion, s.ValidateVersion, s.CutoverVersion}
	for i, step := range userAnonymizeMFAPrimaryRecordPhases() {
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

// Keep the published migration identities and the discovery successor's
// predecessor validation tied to a single definition.
func userAnonymizeMFAPrimaryRecordPhases() [3]struct{ name, sql string } {
	return [3]struct{ name, sql string }{
		{"identity_password_user_anonymize_mfa_primary_record_add", userAnonymizeMFAPrimaryRecordAddSQL},
		{"identity_password_user_anonymize_mfa_primary_record_validate", userAnonymizeMFAPrimaryRecordValidateSQL},
		{"identity_password_user_anonymize_mfa_primary_record_cutover", userAnonymizeMFAPrimaryRecordCutoverSQL},
	}
}

func validUserAnonymizeMFAPrimaryRecordPredecessors(ctx context.Context, history []migrations.Migration, before migrations.Version) bool {
	if len(history) == 0 || len(history) > migrations.MaxMigrationFiles-3 {
		return false
	}
	phases := userAnonymizeSigninRecordPhases()
	if history[len(history)-1].Name() == phases[len(phases)-1].name {
		if len(history) <= len(phases) {
			return false
		}
		offset := len(history) - len(phases)
		for i := len(phases) - 1; i >= 0; i-- {
			actual, phase := history[offset+i], phases[i]
			expected, err := migrations.NewMigration(actual.Version(), phase.name, migrations.TransactionModeDefault, phase.sql, "")
			if err != nil || actual != expected || actual.Version() >= before {
				return false
			}
			before = actual.Version()
		}
		history = history[:offset]
	}
	// Reuse the completed-signin owner's validation for the exact native
	// prefix, including its independent optional concurrent discovery index.
	return validUserAnonymizeSigninRecordPredecessors(ctx, history, before)
}

// Match the committed credential-material disposition tuple and approved bounds.
// identity.version owns the positive uint64 generation and retention bounds.
const userAnonymizeMFAPrimaryRecordShapeSQL = `(
 (record IS NOT NULL AND octet_length(record) BETWEEN 1 AND 32768
  AND num_nonnulls(erased_cascade_id,erased_generation,erased_contract_version,erased_contract_fingerprint,erased_retention_policy_version)=0)
 OR (record IS NULL
  AND num_nonnulls(erased_cascade_id,erased_generation,erased_contract_version,erased_contract_fingerprint,erased_retention_policy_version)=5
  AND erased_cascade_id ~ '^[A-Za-z0-9_-]{22}$'
  AND erased_contract_version BETWEEN 1 AND 4294967295
  AND octet_length(erased_contract_fingerprint)=32
  AND erased_contract_fingerprint<>decode(repeat('00',32),'hex'))
)`

// persistMFASigninPrimary inserts original evidence once. Newly permit only its
// payload-to-marker transition, retaining the forever digest used by the native
// continuation. Exact retries read their marker instead of rewriting custody.
const userAnonymizeMFAPrimaryRecordGuardBodySQL = `
BEGIN
 IF TG_OP='DELETE' OR TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION 'immutable password MFA primary custody' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.record IS NOT NULL AND num_nonnulls(NEW.erased_cascade_id,NEW.erased_generation,
    NEW.erased_contract_version,NEW.erased_contract_fingerprint,NEW.erased_retention_policy_version)=0 THEN
   RETURN NEW;
  END IF;
  RAISE EXCEPTION 'password MFA primary requires original payload' USING ERRCODE='23514';
 END IF;
 IF OLD.record IS NULL OR NEW.record IS NOT NULL OR num_nonnulls(OLD.erased_cascade_id,OLD.erased_generation,
    OLD.erased_contract_version,OLD.erased_contract_fingerprint,OLD.erased_retention_policy_version)<>0 OR
    ROW(NEW.proof_id,NEW.tenant_id,NEW.user_id,NEW.command_id,NEW.purpose,NEW.record_digest)
    IS DISTINCT FROM ROW(OLD.proof_id,OLD.tenant_id,OLD.user_id,OLD.command_id,OLD.purpose,OLD.record_digest) THEN
  RAISE EXCEPTION 'irreversible password MFA primary disposition' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
`

// Nullable metadata does not rewrite records. The physical predecessor must
// still forbid NULL so Add/Validate cannot prematurely admit payload erasure.
const userAnonymizeMFAPrimaryRecordAddSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity_password.mfa_primary_records IN ACCESS EXCLUSIVE MODE;
DO $identity_password_mfa_primary_record_add$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
  WHERE attrelid='identity_password.mfa_primary_records'::pg_catalog.regclass
  AND attname='record' AND NOT attisdropped AND attnotnull) THEN
  RAISE EXCEPTION 'password MFA primary predecessor is nullable' USING ERRCODE='55000';
 END IF;
END
$identity_password_mfa_primary_record_add$;
ALTER TABLE identity_password.mfa_primary_records
 ADD COLUMN erased_cascade_id text COLLATE "C",
 ADD COLUMN erased_generation identity.version,
 ADD COLUMN erased_contract_version bigint,
 ADD COLUMN erased_contract_fingerprint bytea,
 ADD COLUMN erased_retention_policy_version identity.version,
 ADD CONSTRAINT mfa_primary_records_user_anonymize_payload CHECK ` + userAnonymizeMFAPrimaryRecordShapeSQL + ` NOT VALID;
CREATE FUNCTION identity_password.guard_mfa_primary_record_disposition() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$` + userAnonymizeMFAPrimaryRecordGuardBodySQL + `$guard$;
CREATE TRIGGER mfa_primary_record_disposition_guard BEFORE INSERT OR UPDATE OR DELETE
 ON identity_password.mfa_primary_records FOR EACH ROW EXECUTE FUNCTION identity_password.guard_mfa_primary_record_disposition();
CREATE TRIGGER mfa_primary_record_disposition_no_truncate BEFORE TRUNCATE
 ON identity_password.mfa_primary_records FOR EACH STATEMENT EXECUTE FUNCTION identity_password.guard_mfa_primary_record_disposition();`

const userAnonymizeMFAPrimaryRecordValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity_password.mfa_primary_records VALIDATE CONSTRAINT mfa_primary_records_user_anonymize_payload;`

// Reuse the consumption owner's empty temporary-relation comparison pattern
// for exact server-deparsed constraint identity. No payload, progress or proof
// is stored there. The short exclusive lock covers metadata checks/cutover,
// never the separately committed validation scan or an existing-row rewrite.
const userAnonymizeMFAPrimaryRecordCutoverSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity_password.mfa_primary_records IN ACCESS EXCLUSIVE MODE;
CREATE TEMP TABLE identity_password_mfa_primary_record_shape (
 record bytea,
 erased_cascade_id text COLLATE "C",
 erased_generation identity.version,
 erased_contract_version bigint,
 erased_contract_fingerprint bytea,
 erased_retention_policy_version identity.version,
 CONSTRAINT expected_payload CHECK ` + userAnonymizeMFAPrimaryRecordShapeSQL + `
) ON COMMIT DROP;
DO $identity_password_mfa_primary_record_cutover$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint actual
  JOIN pg_catalog.pg_constraint expected
   ON expected.conrelid='pg_temp.identity_password_mfa_primary_record_shape'::pg_catalog.regclass AND expected.conname='expected_payload'
  WHERE actual.conrelid='identity_password.mfa_primary_records'::pg_catalog.regclass
  AND actual.conname='mfa_primary_records_user_anonymize_payload' AND actual.contype='c' AND actual.convalidated
  AND pg_catalog.pg_get_expr(actual.conbin,actual.conrelid)=pg_catalog.pg_get_expr(expected.conbin,expected.conrelid))
 OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
  WHERE p.oid=pg_catalog.to_regprocedure('identity_password.guard_mfa_primary_record_disposition()')
  AND NOT p.prosecdef AND p.provolatile='v' AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog']
  AND p.prosrc=$expected_guard$` + userAnonymizeMFAPrimaryRecordGuardBodySQL + `$expected_guard$)
 OR EXISTS (SELECT 1 FROM (VALUES
  ('mfa_primary_record_disposition_guard',31),('mfa_primary_record_disposition_no_truncate',34)
 ) required(name,kind) WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid='identity_password.mfa_primary_records'::pg_catalog.regclass AND t.tgname=required.name
  AND t.tgfoid=pg_catalog.to_regprocedure('identity_password.guard_mfa_primary_record_disposition()')
  AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=required.kind AND t.tgqual IS NULL AND t.tgnargs=0
  AND t.tgattr=''::pg_catalog.int2vector AND t.tgparentid=0 AND t.tgconstraint=0
  AND NOT t.tgdeferrable AND NOT t.tginitdeferred)) THEN
  RAISE EXCEPTION 'password MFA primary erasure guard is not validated' USING ERRCODE='55000';
 END IF;
END
$identity_password_mfa_primary_record_cutover$;
ALTER TABLE identity_password.mfa_primary_records
 ALTER COLUMN record DROP NOT NULL,
 DROP CONSTRAINT mfa_primary_records_record_check;`
