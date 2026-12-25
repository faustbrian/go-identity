package passwordpostgres

import (
	"context"
	"math"
	"reflect"
	"strings"

	identity "github.com/faustbrian/go-identity"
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
	return loadConsumptionHistory(ctx, s.Base, userAnonymizeConsumption, s.AddVersion, s.ValidateVersion, s.CutoverVersion)
}

// consumptionProfile is one request-specific consumption suffix: the purpose
// it admits and the label in its migration, constraint and guard names.
type consumptionProfile struct {
	purpose, label string
}

var (
	userAnonymizeConsumption = consumptionProfile{purpose: "identity.user.anonymize", label: "user_anonymize"}
	deletionConsumption      = consumptionProfile{purpose: "identity.deletion.request", label: "identity_deletion"}
	stackedConsumptions      = []consumptionProfile{userAnonymizeConsumption, deletionConsumption}
)

// template renders one of the shared suffix templates for p. Names and the
// purpose are substituted in the template text only, never in the predicate,
// so a predecessor that already admits another profile's purpose keeps it.
func (p consumptionProfile) template(t string) string {
	return strings.NewReplacer("identity.user.anonymize", p.purpose, "user_anonymize", p.label).Replace(t)
}

func (p consumptionProfile) stepNames() [3]string {
	return [3]string{
		"identity_password_" + p.label + "_consumption_add",
		"identity_password_" + p.label + "_consumption_validate",
		"identity_password_" + p.label + "_consumption_cutover",
	}
}

// loadConsumptionHistory authenticates Base as the native password history
// plus known native suffixes, including another profile's consumption suffix
// regenerated from its own prefix, and appends p's three steps.
func loadConsumptionHistory(ctx context.Context, source migrations.Source, p consumptionProfile, add, validate, cutover migrations.Version) ([]migrations.Migration, error) {
	if ctx == nil || source == nil || add == 0 || validate <= add || cutover <= validate || cutover > migrations.Version(math.MaxInt64) {
		return nil, password.ErrPasswordWork
	}
	base := reflect.ValueOf(source)
	if nillable := base.Kind() == reflect.Chan || base.Kind() == reflect.Func || base.Kind() == reflect.Interface || base.Kind() == reflect.Map || base.Kind() == reflect.Pointer || base.Kind() == reflect.Slice; nillable && base.IsNil() {
		return nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := source.Load(ctx)
	if err != nil {
		return nil, err
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	predicate, err := consumptionPredicate(ctx, history, add, p)
	if err != nil {
		return nil, err
	}
	expanded := strings.Replace(predicate, consumptionPurposeList, consumptionPurposeList+"'"+p.purpose+"',", 1)
	if expanded == predicate {
		return nil, password.ErrPasswordWork
	}
	replacements := strings.NewReplacer("@previous@", predicate, "@expanded@", expanded)
	names := p.stepNames()
	steps := []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{add, names[0], replacements.Replace(p.template(userAnonymizeConsumptionAddSQL))},
		{validate, names[1], p.template(userAnonymizeConsumptionValidateSQL)},
		{cutover, names[2], replacements.Replace(p.template(userAnonymizeConsumptionCutoverSQL))},
	}
	result := append([]migrations.Migration(nil), history...)
	for _, step := range steps {
		migration, err := migrations.NewMigration(step.version, step.name, migrations.TransactionModeDefault, step.sql, "")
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

const consumptionPurposeList = "consumed_purpose IN ("

const organizationDeletionConsumptionAdd = "identity_password_organization_deletion_consumption_add"

// consumptionPredicate authenticates history and returns the one-use tuple
// predicate its last consumption step installed. A suffix of another
// profile is accepted only when it equals that profile's own regeneration
// from the preceding history; p's own suffix, or any unknown step, denies.
func consumptionPredicate(ctx context.Context, history []migrations.Migration, before migrations.Version, p consumptionProfile) (string, error) {
	canonical, err := (MigrationSource{}).Load(ctx)
	if err != nil {
		return "", err
	}
	if len(history) < len(canonical) || len(history) > migrations.MaxMigrationFiles-3 {
		return "", password.ErrPasswordWork
	}
	for i, expected := range canonical {
		if history[i] != expected {
			return "", password.ErrPasswordWork
		}
	}
	predicate, err := installedPredicate(mfaReauthenticationConsumptionSQL)
	if err != nil {
		return "", err
	}
	seen := make(map[string]bool, len(history))
	var previousVersion migrations.Version
	// stackedSeen marks installed suffixes of other profiles. After one, no
	// native replacement may change the consumption tuple again; several
	// distinct stacked suffixes may follow each other.
	stackedSeen := map[string]bool{}
	for i := 0; i < len(history); i++ {
		step := history[i]
		if step.Version() <= previousVersion || step.Version() >= before || seen[step.Name()] {
			return "", password.ErrPasswordWork
		}
		previousVersion = step.Version()
		seen[step.Name()] = true
		if i < len(canonical) {
			continue
		}
		if step.Name() == organizationDeletionConsumptionAdd {
			// The organization deletion purpose is its own owner's suffix:
			// authenticate it by regenerating it from its prefix.
			if stackedSeen[step.Name()] || i+2 >= len(history) {
				return "", password.ErrPasswordWork
			}
			regenerated, err := (OrganizationDeletionReauthenticationMigrationSource{Base: fixedPasswordHistory(history[:i]), AddVersion: step.Version(), ValidateVersion: history[i+1].Version(), CutoverVersion: history[i+2].Version()}).Load(ctx)
			if err != nil {
				return "", err
			}
			for j := range 3 {
				if history[i+j] != regenerated[i+j] || j > 0 && (history[i+j].Version() >= before || seen[history[i+j].Name()]) {
					return "", password.ErrPasswordWork
				}
				seen[history[i+j].Name()] = true
			}
			expanded := strings.Replace(predicate, consumptionPurposeList, consumptionPurposeList+"'identity.organization.delete',", 1)
			if expanded == predicate {
				return "", password.ErrPasswordWork
			}
			predicate = expanded
			previousVersion = history[i+2].Version()
			stackedSeen[step.Name()] = true
			i += 2
			continue
		}
		if stacked, ok := stackedConsumption(step.Name()); ok {
			if stacked == p || stackedSeen[step.Name()] || i+2 >= len(history) {
				return "", password.ErrPasswordWork
			}
			regenerated, err := loadConsumptionHistory(ctx, fixedPasswordHistory(history[:i]), stacked, step.Version(), history[i+1].Version(), history[i+2].Version())
			if err != nil {
				return "", err
			}
			suffix := regenerated[len(regenerated)-3:]
			for j := range suffix {
				if history[i+j] != suffix[j] {
					return "", password.ErrPasswordWork
				}
			}
			// The cutover installs the regenerated expansion.
			if predicate, err = regeneratedPredicate(ctx, history[:i], stacked); err != nil {
				return "", err
			}
			for j := 1; j <= 2; j++ {
				if history[i+j].Version() >= before || seen[history[i+j].Name()] {
					return "", password.ErrPasswordWork
				}
				seen[history[i+j].Name()] = true
			}
			previousVersion = history[i+2].Version()
			stackedSeen[step.Name()] = true
			i += 2
			continue
		}
		knownSQL, consumption := userAnonymizeKnownPredecessorSQL(ctx, step)
		if err := identity.CallerCause(ctx); err != nil {
			return "", err
		}
		if knownSQL == "" {
			return "", password.ErrPasswordWork
		}
		expected, err := migrations.NewMigration(step.Version(), step.Name(), migrations.TransactionModeDefault, knownSQL, "")
		if err != nil || step != expected {
			return "", password.ErrPasswordWork
		}
		if consumption {
			// A native predecessor after another profile's suffix would
			// replace the predicate that suffix installed.
			if len(stackedSeen) != 0 {
				return "", password.ErrPasswordWork
			}
			if predicate, err = installedPredicate(knownSQL); err != nil {
				return "", err
			}
		}
	}
	return predicate, nil
}

// regeneratedPredicate is the predicate a stacked profile's cutover leaves:
// its predecessor's, expanded by its purpose.
func regeneratedPredicate(ctx context.Context, prefix []migrations.Migration, stacked consumptionProfile) (string, error) {
	previous, err := consumptionPredicate(ctx, prefix, migrations.Version(math.MaxInt64), stacked)
	if err != nil {
		return "", err
	}
	expanded := strings.Replace(previous, consumptionPurposeList, consumptionPurposeList+"'"+stacked.purpose+"',", 1)
	if expanded == previous {
		return "", password.ErrPasswordWork
	}
	return expanded, nil
}

func stackedConsumption(name string) (consumptionProfile, bool) {
	for _, p := range stackedConsumptions {
		if name == p.stepNames()[0] {
			return p, true
		}
	}
	return consumptionProfile{}, false
}

// installedPredicate extracts the complete tuple predicate a native
// consumption step installs.
func installedPredicate(sql string) (string, error) {
	const marker = " ADD CONSTRAINT reauthentication_consumption_complete CHECK "
	_, predicate, ok := strings.Cut(sql, marker)
	if !ok || !strings.HasSuffix(predicate, ";\n") {
		return "", password.ErrPasswordWork
	}
	return strings.TrimSuffix(predicate, ";\n"), nil
}

// fixedPasswordHistory replays an already authenticated prefix.
type fixedPasswordHistory []migrations.Migration

func (h fixedPasswordHistory) Load(context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), h...), nil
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
