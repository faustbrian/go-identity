package passwordpostgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// OrganizationDeletionReauthenticationMigrationSource reserves a forward-only
// expansion of the existing password-owned consumption marker. It grants no
// organization deletion authority or cascade completion. Every installed
// predecessor and selected optional purpose must remain unchanged.
type OrganizationDeletionReauthenticationMigrationSource struct {
	Base                                        migrations.Source
	AddVersion, ValidateVersion, CutoverVersion migrations.Version
}

// Load appends separate NOT VALID, validation and metadata-only cutover steps.
// The old guard remains effective until cutover. Every predecessor must be an
// authentic published native definition, including a complete anonymize suffix
// when installed. Unknown, changed or partial histories fail closed without IO.
func (s OrganizationDeletionReauthenticationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidateVersion <= s.AddVersion || s.CutoverVersion <= s.ValidateVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, password.ErrPasswordWork
	}
	// Reuse the native source's bounded context/Base/version validation, without
	// publishing or changing its temporary appended action-purpose definition.
	history, err := (ActionReauthenticationMigrationSource{Base: s.Base, Version: s.AddVersion}).Load(ctx)
	if err != nil {
		return nil, err
	}
	history = history[:len(history)-1]
	previous, err := organizationDeletionConsumptionPredicate(ctx, history)
	if err != nil {
		return nil, err
	}
	expanded := strings.Replace(previous, "consumed_purpose IN (", "consumed_purpose IN ('identity.organization.delete',", 1)
	if expanded == previous {
		return nil, password.ErrPasswordWork
	}
	bindings := strings.NewReplacer("@previous@", previous, "@expanded@", expanded)
	// Reuse the existing one-use owner's three-phase constraint expansion. Only
	// this suffix's private names/messages and exact added purpose differ; all
	// earlier purpose predicates, tuple checks, keys and records stay intact.
	names := strings.NewReplacer("user_anonymize", "organization_deletion", "password anonymize", "password organization deletion")
	steps := []struct {
		version   migrations.Version
		name, sql string
	}{
		{s.AddVersion, "identity_password_organization_deletion_consumption_add", userAnonymizeConsumptionAddSQL},
		{s.ValidateVersion, "identity_password_organization_deletion_consumption_validate", userAnonymizeConsumptionValidateSQL},
		{s.CutoverVersion, "identity_password_organization_deletion_consumption_cutover", userAnonymizeConsumptionCutoverSQL},
	}
	result := append([]migrations.Migration(nil), history...)
	for _, step := range steps {
		sql := bindings.Replace(names.Replace(step.sql))
		migration, err := migrations.NewMigration(step.version, step.name, migrations.TransactionModeDefault, sql, "")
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

func organizationDeletionConsumptionPredicate(ctx context.Context, history []migrations.Migration) (string, error) {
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
	predicate, err := organizationDeletionNativePredicate(mfaReauthenticationConsumptionSQL)
	if err != nil {
		return "", err
	}
	seen := make(map[string]bool, len(history))
	var previousVersion migrations.Version
	// anonymizeSelected marks any installed stacked suffix: a native
	// replacement after one would drop its purpose.
	anonymizeSelected := false
	stackedSeen := map[consumptionProfile]bool{}
	for i := 0; i < len(history); i++ {
		step := history[i]
		if step.Version() <= previousVersion || seen[step.Name()] {
			return "", password.ErrPasswordWork
		}
		previousVersion = step.Version()
		seen[step.Name()] = true
		if i < len(canonical) {
			continue
		}
		if stacked, ok := stackedConsumption(step.Name()); ok {
			// Authenticate an installed stacked consumption suffix (user
			// anonymization or self-service deletion) by regenerating it from
			// its own prefix through its owner, never by name alone.
			if stackedSeen[stacked] || i+2 >= len(history) {
				return "", password.ErrPasswordWork
			}
			expected, err := loadConsumptionHistory(ctx, organizationDeletionHistorySource(history[:i]), stacked, step.Version(), history[i+1].Version(), history[i+2].Version())
			if err != nil {
				return "", err
			}
			for offset := range 3 {
				if expected[i+offset] != history[i+offset] {
					return "", password.ErrPasswordWork
				}
			}
			predicate = strings.Replace(predicate, "consumed_purpose IN (", "consumed_purpose IN ('"+stacked.purpose+"',", 1)
			previousVersion = history[i+2].Version()
			stackedSeen[stacked] = true
			anonymizeSelected = true
			i += 2
			continue
		}
		if step.Name() == "identity_password_user_anonymize_material_add" {
			// Material erasure has its own complete native suffix. Authenticate
			// all phases through that owner; it changes no consumption purpose.
			if i+2 >= len(history) {
				return "", password.ErrPasswordWork
			}
			expected, err := (UserAnonymizeMaterialMigrationSource{
				Base: organizationDeletionHistorySource(history[:i]), AddVersion: step.Version(),
				ValidateVersion: history[i+1].Version(), CutoverVersion: history[i+2].Version(),
			}).Load(ctx)
			if err != nil {
				return "", err
			}
			for offset := range 3 {
				if expected[i+offset] != history[i+offset] {
					return "", password.ErrPasswordWork
				}
			}
			previousVersion = history[i+2].Version()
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
			// Legacy replacement suffixes must precede an installed anonymize
			// expansion; accepting one afterward would drop its selected purpose.
			if anonymizeSelected {
				return "", password.ErrPasswordWork
			}
			predicate, err = organizationDeletionNativePredicate(known)
			if err != nil {
				return "", err
			}
		}
	}
	// The organization lifecycle purposes may come from the lifecycle step or
	// from a native replacement (anonymous upgrade, passkey) that already
	// lists them; the authenticated live predicate decides.
	if !strings.Contains(predicate, "'identity.organization.archive'") || !strings.Contains(predicate, "'identity.organization.restore'") {
		return "", password.ErrPasswordWork
	}
	return predicate, identity.CallerCause(ctx)
}

func organizationDeletionNativePredicate(sql string) (string, error) {
	_, predicate, ok := strings.Cut(sql, " ADD CONSTRAINT reauthentication_consumption_complete CHECK ")
	if !ok || !strings.HasSuffix(predicate, ";\n") {
		return "", password.ErrPasswordWork
	}
	return strings.TrimSuffix(predicate, ";\n"), nil
}

// This immutable prefix is supplied only to the existing native history owner.
// It neither discovers migrations nor retains an executable runtime authority.
type organizationDeletionHistorySource []migrations.Migration

func (s organizationDeletionHistorySource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append([]migrations.Migration(nil), s...), nil
}
