package passwordpostgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SecurityKeyReauthenticationMigrationSource appends only the exact security-key
// enrollment-options purpose to the existing password-owned one-use tuple. Base
// must preserve native history and selected suffixes byte for byte. Allocate
// three permanent versions after Base; enable the writer only after cutover.
// Existing records, foreign keys, indexes and signatures remain unchanged.
type SecurityKeyReauthenticationMigrationSource struct {
	Base                                        migrations.Source
	AddVersion, ValidateVersion, CutoverVersion migrations.Version
}

// Load appends expansion, independently committed validation and metadata-only
// cutover. The prior constraint stays effective through partial installation.
// Unknown/changed/partial native histories fail closed. No IO, down migration,
// implicit installation or broad consumption-purpose allowance is introduced.
func (s SecurityKeyReauthenticationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidateVersion <= s.AddVersion || s.CutoverVersion <= s.ValidateVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, password.ErrPasswordWork
	}
	// Reuse existing bounded Base/context/version validation, without publishing
	// its temporary action-purpose step or depending on action enrollment.
	history, err := (ActionReauthenticationMigrationSource{Base: s.Base, Version: s.AddVersion}).Load(ctx)
	if err != nil {
		return nil, err
	}
	history = history[:len(history)-1]
	predicate, err := securityKeyConsumptionPredecessor(ctx, history)
	if err != nil {
		return nil, err
	}
	expanded := strings.Replace(predicate, "consumed_purpose IN (", "consumed_purpose IN ('"+securityKeyEnrollmentAction+"',", 1)
	if expanded == predicate {
		return nil, password.ErrPasswordWork
	}
	names := strings.NewReplacer("user_anonymize", "security_key_enrollment", "password anonymize", "password security-key enrollment")
	bindings := strings.NewReplacer("@previous@", predicate, "@expanded@", expanded)
	steps := []struct {
		version   migrations.Version
		name, sql string
	}{
		{s.AddVersion, "identity_password_security_key_enrollment_consumption_add", userAnonymizeConsumptionAddSQL},
		{s.ValidateVersion, "identity_password_security_key_enrollment_consumption_validate", userAnonymizeConsumptionValidateSQL},
		{s.CutoverVersion, "identity_password_security_key_enrollment_consumption_cutover", userAnonymizeConsumptionCutoverSQL},
	}
	result := append([]migrations.Migration(nil), history...)
	for _, step := range steps {
		migration, err := migrations.NewMigration(step.version, step.name, migrations.TransactionModeDefault, bindings.Replace(names.Replace(step.sql)), "")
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

// Authenticate installed bytes through their original native owner. The
// running predicate is the actual last installed guard, not a copied superset
// of optional purposes. Complete additive suffixes cannot be silently dropped
// by admitting an older replacement consumption guard after them.
func securityKeyConsumptionPredecessor(ctx context.Context, history []migrations.Migration) (string, error) {
	canonical, err := (MigrationSource{}).Load(ctx)
	if err != nil {
		return "", err
	}
	if len(history) < len(canonical) || len(history) > migrations.MaxMigrationFiles-3 {
		return "", password.ErrPasswordWork
	}
	for i, old := range canonical {
		if history[i] != old {
			return "", password.ErrPasswordWork
		}
	}
	predicate, err := organizationDeletionNativePredicate(mfaReauthenticationConsumptionSQL)
	if err != nil {
		return "", err
	}
	seen := make(map[string]bool, len(history))
	var previous migrations.Version
	additive := false
	for i := 0; i < len(history); i++ {
		step := history[i]
		if step.Version() <= previous || seen[step.Name()] {
			return "", password.ErrPasswordWork
		}
		previous, seen[step.Name()] = step.Version(), true
		if i < len(canonical) {
			continue
		}
		var source migrations.Source
		purpose := ""
		switch step.Name() {
		case "identity_password_user_anonymize_consumption_add":
			if i+2 >= len(history) {
				return "", password.ErrPasswordWork
			}
			source = UserAnonymizeConsumptionMigrationSource{Base: organizationDeletionHistorySource(history[:i]), AddVersion: step.Version(), ValidateVersion: history[i+1].Version(), CutoverVersion: history[i+2].Version()}
			purpose = "identity.user.anonymize"
		case "identity_password_organization_deletion_consumption_add":
			if i+2 >= len(history) {
				return "", password.ErrPasswordWork
			}
			source = OrganizationDeletionReauthenticationMigrationSource{Base: organizationDeletionHistorySource(history[:i]), AddVersion: step.Version(), ValidateVersion: history[i+1].Version(), CutoverVersion: history[i+2].Version()}
			purpose = "identity.organization.delete"
		case "identity_password_user_anonymize_material_add":
			if i+2 >= len(history) {
				return "", password.ErrPasswordWork
			}
			source = UserAnonymizeMaterialMigrationSource{Base: organizationDeletionHistorySource(history[:i]), AddVersion: step.Version(), ValidateVersion: history[i+1].Version(), CutoverVersion: history[i+2].Version()}
		}
		if source != nil {
			expected, err := source.Load(ctx)
			if err != nil {
				return "", err
			}
			for offset := range 3 {
				if expected[i+offset] != history[i+offset] || seen[history[i+offset].Name()] && offset != 0 {
					return "", password.ErrPasswordWork
				}
				seen[history[i+offset].Name()] = true
			}
			if purpose != "" {
				predicate = strings.Replace(predicate, "consumed_purpose IN (", "consumed_purpose IN ('"+purpose+"',", 1)
				additive = true
			}
			previous = history[i+2].Version()
			i += 2
			continue
		}
		known, consumption := userAnonymizeKnownPredecessorSQL(ctx, step)
		if known == "" {
			return "", password.ErrPasswordWork
		}
		expected, err := migrations.NewMigration(step.Version(), step.Name(), migrations.TransactionModeDefault, known, "")
		if err != nil || expected != step {
			return "", password.ErrPasswordWork
		}
		if consumption {
			if additive {
				return "", password.ErrPasswordWork
			}
			predicate, err = organizationDeletionNativePredicate(known)
			if err != nil {
				return "", err
			}
		}
	}
	return predicate, identity.CallerCause(ctx)
}
