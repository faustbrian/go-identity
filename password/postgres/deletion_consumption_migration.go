package passwordpostgres

import (
	"context"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// DeletionConsumptionMigrationSource appends request-specific consumption to
// an authenticated native password prefix. It preserves all selected preceding
// purposes and the existing all-or-none tuple. Three forward versions install,
// validate, then cut over the guard without rewriting signed proof records.
// It accepts the same native predecessor histories as the anonymization
// source, including an installed anonymization consumption suffix, which is
// authenticated by regenerating it from its own prefix; the deletion purpose
// is then added beside identity.user.anonymize.
type DeletionConsumptionMigrationSource struct {
	Base                                        migrations.Source
	AddVersion, ValidateVersion, CutoverVersion migrations.Version
}

func (s DeletionConsumptionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return loadConsumptionHistory(ctx, s.Base, deletionConsumption, s.AddVersion, s.ValidateVersion, s.CutoverVersion)
}
