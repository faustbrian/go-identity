package passwordpostgres

import (
	"context"
	"math"
	"reflect"
	"strings"

	"github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeConsumptionMigrationSource extends the installed password proof's
// existing one-use tuple only for identity.user.anonymize. Base must retain the
// native password history and selected native suffixes byte for byte. Allocate
// three permanent ordered versions after Base, and install all three before
// enabling the anonymization writer. Load performs no IO or migration execution.
// No rows, signed records, command foreign keys or unique indexes are replaced.
// Disable the writer on code rollback and retain this forward-only history.
type UserAnonymizeConsumptionMigrationSource struct {
	Base                                        migrations.Source
	AddVersion, ValidateVersion, CutoverVersion migrations.Version
}

var _ migrations.Source = UserAnonymizeConsumptionMigrationSource{}

// Load appends a NOT VALID guard, a separately committed validation scan, and a
// validated metadata-only cutover. The old guard remains effective until cutover,
// so mixed writers cannot use anonymization during a partially applied rollout.
// Unknown or changed native history, invalid ordering, nil inputs and cancellation
// return no partial history. Base and context errors retain their classification.
func (s UserAnonymizeConsumptionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Base == nil || s.AddVersion == 0 || s.ValidateVersion <= s.AddVersion || s.CutoverVersion <= s.ValidateVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, password.ErrPasswordWork
	}
	base := reflect.ValueOf(s.Base)
	switch base.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if base.IsNil() {
			return nil, password.ErrPasswordWork
		}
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
	canonical, err := (MigrationSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) < len(canonical) || len(history) > migrations.MaxMigrationFiles-3 {
		return nil, password.ErrPasswordWork
	}
	for i, expected := range canonical {
		if history[i] != expected {
			return nil, password.ErrPasswordWork
		}
	}
	previousSQL := mfaReauthenticationConsumptionSQL
	seen := make(map[string]bool, len(history))
	var previousVersion migrations.Version
	for i, step := range history {
		if step.Version() <= previousVersion || step.Version() >= s.AddVersion || seen[step.Name()] {
			return nil, password.ErrPasswordWork
		}
		previousVersion = step.Version()
		seen[step.Name()] = true
		if i < len(canonical) {
			continue
		}
		knownSQL, consumption := userAnonymizeKnownPredecessorSQL(ctx, step)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if knownSQL == "" {
			return nil, password.ErrPasswordWork
		}
		expected, err := migrations.NewMigration(step.Version(), step.Name(), migrations.TransactionModeDefault, knownSQL, "")
		if err != nil || step != expected {
			return nil, password.ErrPasswordWork
		}
		if consumption {
			previousSQL = knownSQL
		}
	}
	// Each authentic native consumption suffix has the same closed tuple shape;
	// only the last installed definition determines which optional purposes exist.
	const marker = " ADD CONSTRAINT reauthentication_consumption_complete CHECK "
	_, predicate, ok := strings.Cut(previousSQL, marker)
	if !ok || !strings.HasSuffix(predicate, ";\n") {
		return nil, password.ErrPasswordWork
	}
	predicate = strings.TrimSuffix(predicate, ";\n")
	const purposeList = "consumed_purpose IN ("
	expanded := strings.Replace(predicate, purposeList, purposeList+"'identity.user.anonymize',", 1)
	if expanded == predicate {
		return nil, password.ErrPasswordWork
	}
	replacements := strings.NewReplacer("@previous@", predicate, "@expanded@", expanded)
	steps := []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.AddVersion, "identity_password_user_anonymize_consumption_add", replacements.Replace(userAnonymizeConsumptionAddSQL)},
		{s.ValidateVersion, "identity_password_user_anonymize_consumption_validate", userAnonymizeConsumptionValidateSQL},
		{s.CutoverVersion, "identity_password_user_anonymize_consumption_cutover", replacements.Replace(userAnonymizeConsumptionCutoverSQL)},
	}
	result := append([]migrations.Migration(nil), history...)
	for _, step := range steps {
		migration, err := migrations.NewMigration(step.version, step.name, migrations.TransactionModeDefault, step.sql, "")
		if err != nil {
			return nil, password.ErrPasswordWork
		}
		result = append(result, migration)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// Authenticate the complete native step, not a matching migration name or a
// purpose discovered in arbitrary SQL. Non-consumption suffixes remain distinct.
func userAnonymizeKnownPredecessorSQL(ctx context.Context, step migrations.Migration) (string, bool) {
	consumption := map[string]string{
		"identity_password_email_reauthentication_consumption":                  emailReauthenticationConsumptionSQL,
		"identity_password_action_reauthentication_consumption":                 actionReauthenticationConsumptionSQL,
		"identity_password_phone_reauthentication_consumption":                  phoneReauthenticationConsumptionSQL,
		"identity_password_phone_removal_reauthentication_consumption":          phoneRemovalReauthenticationSQL,
		"identity_password_phone_change_reauthentication_consumption":           phoneChangeReauthenticationSQL,
		"identity_password_organization_lifecycle_reauthentication_consumption": organizationLifecycleReauthenticationSQL,
		"identity_password_anonymous_upgrade_reauthentication_consumption":      anonymousUpgradeReauthenticationSQL,
		"identity_password_passkey_reauthentication_consumption":                passkeyReauthenticationSQL,
		"identity_password_passkey_management_reauthentication_consumption":     passkeyManagementReauthenticationSQL,
		"identity_password_passkey_deletion_reauthentication_consumption":       passkeyDeletionReauthenticationSQL,
	}
	if sql, ok := consumption[step.Name()]; ok {
		return sql, true
	}
	other := map[string]string{
		"identity_password_phone_reset_material_effects": phonePasswordResetMaterialSQL,
		"identity_password_unlink_consumption_expand":    unlinkConsumptionExpandSQL,
		"identity_password_unlink_consumption_index":     unlinkConsumptionIndexSQL,
		"identity_password_unlink_consumption_validate":  unlinkConsumptionValidateSQL,
	}
	if sql, ok := other[step.Name()]; ok {
		return sql, false
	}
	// These native sources retain intentionally different username/phone profiles.
	// Reuse their published SQL instead of creating another copy of those lists.
	var sources []migrations.Source
	switch step.Name() {
	case "identity_password_username_signin":
		sources = []migrations.Source{UsernameSigninMigrationSource{Base: MigrationSource{}, Version: step.Version()}}
	case "identity_password_username_mfa":
		sources = []migrations.Source{UsernameMFAMigrationSource{Base: MigrationSource{}, Version: step.Version()}}
	case "identity_password_phone_signin":
		sources = []migrations.Source{
			PhonePasswordSigninMigrationSource{Base: MigrationSource{}, Version: step.Version()},
			PhonePasswordSigninMigrationSource{Base: MigrationSource{}, Version: step.Version(), UsernameSignin: true},
		}
	case "identity_password_phone_mfa_signin":
		sources = []migrations.Source{
			PhoneMFASigninMigrationSource{Base: MigrationSource{}, Version: step.Version()},
			PhoneMFASigninMigrationSource{Base: MigrationSource{}, Version: step.Version(), UsernameMFA: true},
		}
	}
	for _, source := range sources {
		history, err := source.Load(ctx)
		if err == nil && history[len(history)-1] == step {
			return step.UpSQL(), false
		}
	}
	return "", false
}

// An empty temporary relation lets PostgreSQL deparse both predicates itself:
// whitespace and server casts do not weaken exact native-definition comparison.
// It contains no records and disappears on commit or rollback. The short exclusive
// lock covers only catalog checks and metadata DDL, never the validation scan.
const userAnonymizeConsumptionGuardSQL = `CREATE TEMP TABLE identity_password_user_anonymize_guard (
 consumed_command_id bytea, consumed_purpose text COLLATE "C", consumed_at timestamptz,
 CONSTRAINT expected_previous CHECK @previous@,
 CONSTRAINT expected_expanded CHECK @expanded@
) ON COMMIT DROP;
DO $identity_password_user_anonymize_guard$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint actual
  JOIN pg_catalog.pg_constraint expected ON expected.conrelid='pg_temp.identity_password_user_anonymize_guard'::pg_catalog.regclass AND expected.conname='expected_previous'
  WHERE actual.conrelid='identity_password.reauthentication_records'::pg_catalog.regclass
  AND actual.conname='reauthentication_consumption_complete' AND actual.contype='c' AND actual.convalidated
  AND pg_catalog.pg_get_expr(actual.conbin,actual.conrelid)=pg_catalog.pg_get_expr(expected.conbin,expected.conrelid)
 ) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='password anonymize predecessor constraint mismatch';
 END IF;
END
$identity_password_user_anonymize_guard$;
`

const userAnonymizeConsumptionAddSQL = `SET LOCAL lock_timeout='5s';
LOCK TABLE identity_password.reauthentication_records IN ACCESS EXCLUSIVE MODE;
` + userAnonymizeConsumptionGuardSQL + `ALTER TABLE identity_password.reauthentication_records
 ADD CONSTRAINT reauthentication_consumption_user_anonymize CHECK @expanded@ NOT VALID;
`

const userAnonymizeConsumptionValidateSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_password.reauthentication_records
 VALIDATE CONSTRAINT reauthentication_consumption_user_anonymize;
`

const userAnonymizeConsumptionCutoverSQL = `SET LOCAL lock_timeout='5s';
LOCK TABLE identity_password.reauthentication_records IN ACCESS EXCLUSIVE MODE;
` + userAnonymizeConsumptionGuardSQL + `DO $identity_password_user_anonymize_cutover$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint actual
  JOIN pg_catalog.pg_constraint expected ON expected.conrelid='pg_temp.identity_password_user_anonymize_guard'::pg_catalog.regclass AND expected.conname='expected_expanded'
  WHERE actual.conrelid='identity_password.reauthentication_records'::pg_catalog.regclass
  AND actual.conname='reauthentication_consumption_user_anonymize' AND actual.contype='c' AND actual.convalidated
  AND pg_catalog.pg_get_expr(actual.conbin,actual.conrelid)=pg_catalog.pg_get_expr(expected.conbin,expected.conrelid)
 ) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='password anonymize validated constraint mismatch';
 END IF;
END
$identity_password_user_anonymize_cutover$;
ALTER TABLE identity_password.reauthentication_records DROP CONSTRAINT reauthentication_consumption_complete;
ALTER TABLE identity_password.reauthentication_records
 RENAME CONSTRAINT reauthentication_consumption_user_anonymize TO reauthentication_consumption_complete;
`
