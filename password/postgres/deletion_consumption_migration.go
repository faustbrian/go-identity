package passwordpostgres

import (
	"context"
	"strings"

	"github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// DeletionConsumptionMigrationSource appends request-specific consumption to
// an authenticated native password prefix. It preserves all selected preceding
// purposes and the existing all-or-none tuple. Three forward versions install,
// validate, then cut over the guard without rewriting signed proof records.
// This finite profile accepts the same native predecessor histories as the
// anonymization source, before its optional consumption suffix is installed.
type DeletionConsumptionMigrationSource struct {
	Base                                        migrations.Source
	AddVersion, ValidateVersion, CutoverVersion migrations.Version
}

func (s DeletionConsumptionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	// Reuse the existing native-prefix authentication and staged constraint
	// expansion; only the new operation and migration identities differ.
	history, err := (UserAnonymizeConsumptionMigrationSource{Base: s.Base, AddVersion: s.AddVersion, ValidateVersion: s.ValidateVersion, CutoverVersion: s.CutoverVersion}).Load(ctx)
	if err != nil {
		return nil, err
	}
	for i := len(history) - 3; i < len(history); i++ {
		step := history[i]
		sql := strings.ReplaceAll(step.UpSQL(), "identity.user.anonymize", "identity.deletion.request")
		sql = strings.ReplaceAll(sql, "user_anonymize", "identity_deletion")
		name := strings.ReplaceAll(step.Name(), "user_anonymize", "identity_deletion")
		updated, e := migrations.NewMigration(step.Version(), name, step.TransactionMode(), sql, "")
		if e != nil {
			return nil, password.ErrPasswordWork
		}
		history[i] = updated
	}
	return history, nil
}
