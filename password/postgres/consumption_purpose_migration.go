package passwordpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConsumptionPurposeMigrationSource adds one stacked password consumption
// purpose to the installed one-use tuple guard, reauthentication_consumption_complete,
// by reading the live, validated guard when it runs. Its SQL and checksums
// depend only on Purpose, so enabling purposes in any order, or later on a
// database where others are already installed, composes the same history.
//
// The add step checks that the live guard still has the native tuple shape and
// does nothing when it already admits Purpose, including when an earlier
// purpose-baked history installed it. Otherwise it stages the live guard
// widened by exactly Purpose. Validation runs separately; the cutover swaps the
// staged guard in only if the live guard did not change in between. Probes run
// on an empty temporary table inside always rolled-back subtransactions; no
// row of reauthentication_records is written.
//
// Purpose is one of the stacked purposes: identity.user.anonymize,
// identity.deletion.request, identity.organization.delete or the security-key
// enrollment-options action. Allocate three permanent versions after the
// native password history and any purpose-baked history already applied;
// enable the purpose's writer only after the cutover. No down migration.
//
// Ordering: a native consumption history that replaces the guard with a
// fixed purpose list, such as ActionReauthenticationMigrationSource, must
// never be applied after a runtime purpose: it would drop that purpose while
// the purpose's history stays recorded as applied. Composition must refuse
// such an order, and readiness must call RequireConsumptionPurposes with every
// runtime purpose so a guard that lost one is caught before its writer runs.
//
// Recovery: when the cutover fails because the live guard changed after the
// add step, the cutover step is not recorded and the validated staged guard
// reauthentication_consumption_p_<label> remains beside the unchanged live
// guard. Drop that staged constraint, then apply the purpose again as a new
// history under a fresh namespace, so its add step stages again from the
// current live guard. Rerunning the original namespace runs only its cutover,
// which refuses because the purpose is neither staged nor admitted.
type ConsumptionPurposeMigrationSource struct {
	Purpose                                     string
	AddVersion, ValidateVersion, CutoverVersion migrations.Version
}

var _ migrations.Source = ConsumptionPurposeMigrationSource{}

// consumptionPurposes are the stacked purposes this source may add.
var consumptionPurposes = []string{
	userAnonymizeConsumption.purpose,
	deletionConsumption.purpose,
	"identity.organization.delete",
	securityKeyEnrollmentAction,
}

// Load returns the add, validate and cutover steps without IO. It is safe for
// concurrent callers. An unknown purpose, invalid allocation or nil context
// returns no history; context cancellation is preserved.
func (s ConsumptionPurposeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	known := false
	for _, purpose := range consumptionPurposes {
		known = known || s.Purpose == purpose
	}
	if ctx == nil || !known || s.AddVersion == 0 || s.ValidateVersion <= s.AddVersion || s.CutoverVersion <= s.ValidateVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	label := ConsumptionPurposeLabel(s.Purpose)
	bindings := strings.NewReplacer("@purpose@", s.Purpose, "@label@", label)
	steps := []struct {
		version   migrations.Version
		name, sql string
	}{
		{s.AddVersion, "identity_password_consumption_purpose_" + label + "_add", consumptionPurposeAddSQL},
		{s.ValidateVersion, "identity_password_consumption_purpose_" + label + "_validate", consumptionPurposeValidateSQL},
		{s.CutoverVersion, "identity_password_consumption_purpose_" + label + "_cutover", consumptionPurposeCutoverSQL},
	}
	result := make([]migrations.Migration, 0, len(steps))
	for _, step := range steps {
		migration, err := migrations.NewMigration(step.version, step.name, migrations.TransactionModeDefault, bindings.Replace(step.sql), "")
		if err != nil {
			return nil, password.ErrPasswordWork
		}
		result = append(result, migration)
	}
	return result, nil
}

// ConsumptionPurposeLabel is the stable short label naming purpose's staged
// guard and migration steps: the first 12 hex digits of its SHA-256.
func ConsumptionPurposeLabel(purpose string) string {
	sum := sha256.Sum256([]byte(purpose))
	return hex.EncodeToString(sum[:6])
}

// consumptionPurposeProbeSQL defines identity_password_consumption_probe(expr,
// purpose), which reports whether a CHECK expression over the three tuple
// columns keeps the native shape and admits purpose. It builds an empty
// temporary table per probe and inserts only inside subtransactions that are
// always rolled back.
const consumptionPurposeProbeSQL = `CREATE OR REPLACE FUNCTION pg_temp.identity_password_consumption_probe(expr text, purpose text, OUT shaped boolean, OUT admitted boolean)
LANGUAGE plpgsql AS $identity_password_consumption_probe$
DECLARE
 rejected text[] := ARRAY[
  'NULL, ''identity.password.change'', ''2026-01-01 00:00:00+00''',
  'decode(''000102030405060708090a0b0c0d0e'',''hex''), ''identity.password.change'', ''2026-01-01 00:00:00+00''',
  'decode(''000102030405060708090a0b0c0d0e0f'',''hex''), ''identity.password.change'', ''infinity''',
  'decode(''000102030405060708090a0b0c0d0e0f'',''hex''), NULL, ''2026-01-01 00:00:00+00''',
  'decode(''000102030405060708090a0b0c0d0e0f'',''hex''), ''identity.consumption.unlisted-probe'', ''2026-01-01 00:00:00+00'''];
 tuple text;
 ok boolean;
BEGIN
 DROP TABLE IF EXISTS pg_temp.identity_password_consumption_probe_rows;
 EXECUTE pg_catalog.format('CREATE TEMP TABLE identity_password_consumption_probe_rows (consumed_command_id bytea, consumed_purpose text COLLATE "C", consumed_at timestamptz, CONSTRAINT probe CHECK (%s)) ON COMMIT DROP', expr);
 shaped := pg_temp.identity_password_consumption_probe_admits('NULL, NULL, NULL');
 FOREACH tuple IN ARRAY rejected LOOP
  ok := pg_temp.identity_password_consumption_probe_admits(tuple);
  shaped := shaped AND NOT ok;
 END LOOP;
 admitted := pg_temp.identity_password_consumption_probe_admits('decode(''000102030405060708090a0b0c0d0e0f'',''hex''), ' || pg_catalog.quote_literal(purpose) || ', ''2026-01-01 00:00:00+00''');
 DROP TABLE pg_temp.identity_password_consumption_probe_rows;
END
$identity_password_consumption_probe$;
CREATE OR REPLACE FUNCTION pg_temp.identity_password_consumption_probe_admits(tuple text) RETURNS boolean
LANGUAGE plpgsql AS $identity_password_consumption_probe_admits$
BEGIN
 BEGIN
  EXECUTE 'INSERT INTO pg_temp.identity_password_consumption_probe_rows VALUES (' || tuple || ')';
  RAISE EXCEPTION USING ERRCODE='P0001', MESSAGE='identity_password_consumption_probe_admitted';
 EXCEPTION
  WHEN check_violation THEN RETURN false;
  WHEN raise_exception THEN
   IF SQLERRM='identity_password_consumption_probe_admitted' THEN RETURN true; END IF;
   RAISE;
 END;
END
$identity_password_consumption_probe_admits$;
`

// consumptionPurposeExpansion widens a live guard by exactly one purpose with
// the native tuple shape. Each disjunct is IS TRUE so a NULL result rejects.
const consumptionPurposeExpansion = `'((%s) IS TRUE OR (consumed_command_id IS NOT NULL AND octet_length(consumed_command_id)=16 AND consumed_purpose IS NOT NULL AND consumed_purpose=%L AND consumed_at IS NOT NULL AND isfinite(consumed_at) AND consumed_at>=''0001-01-01 00:00:00+00''::timestamptz AND consumed_at<''10000-01-01 00:00:00+00''::timestamptz) IS TRUE)'`

const consumptionPurposeLiveSQL = `
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO live
 FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='identity_password.reauthentication_records'::pg_catalog.regclass
 AND c.conname='reauthentication_consumption_complete' AND c.contype='c' AND c.convalidated;
 IF live IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='password consumption guard missing or not validated';
 END IF;
`

// The add step introduces the staged guard, so it carries the shape guard.
// The exclusive lock covers catalog checks and metadata DDL only.
const consumptionPurposeAddSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity_password.reauthentication_records IN ACCESS EXCLUSIVE MODE;
` + consumptionPurposeProbeSQL + `DO $identity_password_consumption_purpose_add$
DECLARE
 live text;
 widened text;
 probe record;
BEGIN` + consumptionPurposeLiveSQL + `
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='identity_password.reauthentication_records'::pg_catalog.regclass AND conname='reauthentication_consumption_p_@label@') THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='password consumption purpose already staged';
 END IF;
 probe := pg_temp.identity_password_consumption_probe(live, '@purpose@');
 IF NOT probe.shaped THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='password consumption guard lost its tuple shape';
 END IF;
 IF probe.admitted THEN
  RETURN;
 END IF;
 widened := pg_catalog.format(` + consumptionPurposeExpansion + `, live, '@purpose@');
 probe := pg_temp.identity_password_consumption_probe(widened, '@purpose@');
 IF NOT probe.shaped OR NOT probe.admitted THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='password consumption purpose widening mismatch';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE identity_password.reauthentication_records ADD CONSTRAINT reauthentication_consumption_p_@label@ CHECK (%s) NOT VALID', widened);
END
$identity_password_consumption_purpose_add$;
DROP FUNCTION pg_temp.identity_password_consumption_probe(text, text);
DROP FUNCTION pg_temp.identity_password_consumption_probe_admits(text);
`

// Validation scans without the exclusive lock; normal writes continue.
const consumptionPurposeValidateSQL = `SET LOCAL lock_timeout='2s';
DO $identity_password_consumption_purpose_validate$
BEGIN
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='identity_password.reauthentication_records'::pg_catalog.regclass AND conname='reauthentication_consumption_p_@label@' AND contype='c') THEN
  ALTER TABLE identity_password.reauthentication_records VALIDATE CONSTRAINT reauthentication_consumption_p_@label@;
 END IF;
END
$identity_password_consumption_purpose_validate$;
`

// The cutover swaps the staged guard in only when it is validated and is
// exactly the current live guard widened by the purpose, so an interleaved
// change to the live guard fails closed instead of dropping a purpose.
const consumptionPurposeCutoverSQL = `SET LOCAL lock_timeout='2s';
LOCK TABLE identity_password.reauthentication_records IN ACCESS EXCLUSIVE MODE;
` + consumptionPurposeProbeSQL + `DO $identity_password_consumption_purpose_cutover$
DECLARE
 live text;
 staged text;
 validated boolean;
 probe record;
BEGIN
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid), c.convalidated INTO staged, validated
 FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='identity_password.reauthentication_records'::pg_catalog.regclass
 AND c.conname='reauthentication_consumption_p_@label@' AND c.contype='c';` + consumptionPurposeLiveSQL + `
 IF staged IS NULL THEN
  -- Nothing staged is complete only when the add step found the purpose
  -- already admitted; otherwise a dropped or lost staging must not pass.
  probe := pg_temp.identity_password_consumption_probe(live, '@purpose@');
  IF NOT probe.shaped OR NOT probe.admitted THEN
   RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='password consumption purpose neither staged nor admitted';
  END IF;
  RETURN;
 END IF;
 IF NOT validated THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='password consumption purpose staged guard not validated';
 END IF;
 EXECUTE pg_catalog.format('CREATE TEMP TABLE identity_password_consumption_expected (consumed_command_id bytea, consumed_purpose text COLLATE "C", consumed_at timestamptz, CONSTRAINT expected CHECK (%s)) ON COMMIT DROP', pg_catalog.format(` + consumptionPurposeExpansion + `, live, '@purpose@'));
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint e
  WHERE e.conrelid='pg_temp.identity_password_consumption_expected'::pg_catalog.regclass AND e.conname='expected'
  AND pg_catalog.pg_get_expr(e.conbin,e.conrelid)=staged
 ) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='password consumption guard changed while the purpose was staged';
 END IF;
 DROP TABLE pg_temp.identity_password_consumption_expected;
 ALTER TABLE identity_password.reauthentication_records DROP CONSTRAINT reauthentication_consumption_complete;
 ALTER TABLE identity_password.reauthentication_records RENAME CONSTRAINT reauthentication_consumption_p_@label@ TO reauthentication_consumption_complete;
END
$identity_password_consumption_purpose_cutover$;
DROP FUNCTION pg_temp.identity_password_consumption_probe(text, text);
DROP FUNCTION pg_temp.identity_password_consumption_probe_admits(text);
`
