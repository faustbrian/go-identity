package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// TrustedDeviceUseCounterMigrationSource extends installed protected counter
// checks with the exact remembered-device completion's original-child dimension.
// Allocate Version..Version+2 after every selected MFA/email/passkey counter
// history. Expansion retains the validated original checks; the next transaction
// validates replacements without an ACCESS EXCLUSIVE scan; cutover alone admits
// the new operation. The runner must commit each stage separately. Lock acquisition
// is bounded to two seconds. Existing predicates and all counter evidence survive.
// This forward-only storage selection grants no device authentication or allowance.
type TrustedDeviceUseCounterMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = TrustedDeviceUseCounterMigrationSource{}

// Load returns three pure, concurrent-safe migration stages. Missing, foreign,
// unvalidated or changed predecessor checks fail execution rather than replacing
// their authority. Invalid allocation/context returns no history.
func (s TrustedDeviceUseCounterMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "risk_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	replacer := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema)
	validate := trustedDeviceUseCounterValidateSQL + strings.ReplaceAll(trustedDeviceUseCounterOwnershipSQL, "@require_validated@", "false") + `
ALTER TABLE @schema@.counter_windows VALIDATE CONSTRAINT counter_windows_trusted_device_use_v1;
ALTER TABLE @schema@.counter_snapshots VALIDATE CONSTRAINT counter_snapshots_trusted_device_use_v1;
`
	cutover := trustedDeviceUseCounterCutoverSQL + strings.ReplaceAll(trustedDeviceUseCounterOwnershipSQL, "@require_validated@", "true") + `
ALTER TABLE @schema@.counter_windows DROP CONSTRAINT counter_windows_dimension_check;
ALTER TABLE @schema@.counter_windows RENAME CONSTRAINT counter_windows_trusted_device_use_v1 TO counter_windows_dimension_check;
ALTER TABLE @schema@.counter_snapshots DROP CONSTRAINT counter_snapshots_dimension_check;
ALTER TABLE @schema@.counter_snapshots RENAME CONSTRAINT counter_snapshots_trusted_device_use_v1 TO counter_snapshots_dimension_check;
`
	var history []migrations.Migration
	for i, stage := range []struct{ name, sql string }{
		{"identity_risk_trusted_device_use_counters_expand", trustedDeviceUseCounterExpandSQL},
		{"identity_risk_trusted_device_use_counters_validate", validate},
		{"identity_risk_trusted_device_use_counters_cutover", cutover},
	} {
		migration, err := migrations.NewMigration(s.Version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, replacer.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, migration)
	}
	return history, nil
}

const trustedDeviceUseCounterExpandSQL = `SET LOCAL lock_timeout = '2s';
SET LOCAL search_path = pg_catalog;
LOCK TABLE @schema@.counter_windows, @schema@.counter_snapshots IN ACCESS EXCLUSIVE MODE;
DO $identity_trusted_device_counters$
DECLARE prior_predicate text; replacement_predicate text; owned_table text; branch text;
BEGIN
 FOREACH owned_table IN ARRAY ARRAY['counter_windows','counter_snapshots'] LOOP
  SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO STRICT prior_predicate
  FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass(pg_catalog.format('%I.%I','@schema_name@',owned_table))
  AND c.conname=owned_table || '_dimension_check' AND c.contype='c' AND c.convalidated
  AND (SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid=c.conrelid AND attname='dimension' AND NOT attisdropped)=ANY(c.conkey)
  AND c.conkey <@ ARRAY(SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid=c.conrelid AND attname IN('dimension','operation') AND NOT attisdropped)
  AND (owned_table='counter_windows' OR c.conkey=ARRAY(SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid=c.conrelid AND attname='dimension' AND NOT attisdropped));
  branch := 'dimension=''capability''';
  IF owned_table='counter_windows' THEN
   branch := branch || ' AND operation=''identity.mfa.trusted-device-use''';
  END IF;
  EXECUTE pg_catalog.format('ALTER TABLE %I.%I ADD CONSTRAINT %I CHECK ((%s) OR (%s)) NOT VALID','@schema_name@',owned_table,owned_table || '_trusted_device_use_v1',prior_predicate,branch);
  SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO STRICT replacement_predicate
  FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass(pg_catalog.format('%I.%I','@schema_name@',owned_table))
  AND c.conname=owned_table || '_trusted_device_use_v1' AND c.contype='c';
  EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT %I ON %I.%I IS %L',owned_table || '_trusted_device_use_v1','@schema_name@',owned_table,
   'identity.risk.trusted-device-use.v1:' || md5(prior_predicate || chr(10) || replacement_predicate));
 END LOOP;
END
$identity_trusted_device_counters$;
`

const trustedDeviceUseCounterValidateSQL = `SET LOCAL lock_timeout = '2s';
SET LOCAL search_path = pg_catalog;
LOCK TABLE @schema@.counter_windows, @schema@.counter_snapshots IN SHARE UPDATE EXCLUSIVE MODE;
`

const trustedDeviceUseCounterCutoverSQL = `SET LOCAL lock_timeout = '2s';
SET LOCAL search_path = pg_catalog;
LOCK TABLE @schema@.counter_windows, @schema@.counter_snapshots IN ACCESS EXCLUSIVE MODE;
`

// Like the staged session trusted-device record extension, constraint comments
// bind each replacement to the exact deparsed predecessor/replacement pair.
// Optional histories changed between stages cannot silently lose their branches.
const trustedDeviceUseCounterOwnershipSQL = `DO $identity_trusted_device_counter_ownership$
DECLARE owned_table text;
BEGIN
 FOREACH owned_table IN ARRAY ARRAY['counter_windows','counter_snapshots'] LOOP
  IF NOT EXISTS (
   SELECT 1 FROM pg_catalog.pg_constraint prior
   JOIN pg_catalog.pg_constraint replacement ON replacement.conrelid=prior.conrelid
   WHERE prior.conrelid=pg_catalog.to_regclass(pg_catalog.format('%I.%I','@schema_name@',owned_table))
   AND prior.conname=owned_table || '_dimension_check' AND prior.contype='c' AND prior.convalidated
   AND replacement.conname=owned_table || '_trusted_device_use_v1' AND replacement.contype='c'
   AND (NOT @require_validated@ OR replacement.convalidated)
   AND pg_catalog.obj_description(replacement.oid,'pg_constraint')='identity.risk.trusted-device-use.v1:' || md5(pg_catalog.pg_get_expr(prior.conbin,prior.conrelid) || chr(10) || pg_catalog.pg_get_expr(replacement.conbin,replacement.conrelid))
  ) THEN
   RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='risk trusted-device counter replacement mismatch';
  END IF;
 END LOOP;
END
$identity_trusted_device_counter_ownership$;
`
