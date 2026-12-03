package postgres

import (
	"context"
	"fmt"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PrivacyExportObjectCancellationMigrationSource bounds retained object history
// after the unchanged publication expansion and validation. Apply both forward
// migrations through the application's runner before enabling cancellation.
// Existing rows are not rewritten or truncated; invalid history fails validation.
// The source grants no authority and installs no endpoint. Concurrent use is
// safe when Base is safe for concurrent use.
type PrivacyExportObjectCancellationMigrationSource struct {
	Base              migrations.Source
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = PrivacyExportObjectCancellationMigrationSource{}

// Load appends separate transactional expansion and validation to an owned copy
// of Base. Both versions must follow every base version, and ValidationVersion
// must follow Version. Invalid composition returns InvalidInputError; context
// cancellation and base errors propagate without changing installed history.
func (s PrivacyExportObjectCancellationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "privacy_export_object_cancellation_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	var previous migrations.Version
	var expanded, validated bool
	for _, migration := range history {
		if migration.Version() <= previous || migration.Version() >= s.Version {
			return nil, invalid
		}
		previous = migration.Version()
		switch migration.Name() {
		case "identity_privacy_export_object_publication":
			if expanded || migration.UpSQL() != privacyExportObjectPublicationSQL ||
				migration.DownSQL() != "" || migration.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalid
			}
			expanded = true
		case "identity_privacy_export_object_publication_validate":
			if !expanded || validated || migration.UpSQL() != privacyExportObjectPublicationValidateSQL ||
				migration.DownSQL() != "" || migration.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalid
			}
			validated = true
		}
	}
	if !validated {
		return nil, invalid
	}
	expand, err := migrations.NewMigration(s.Version, "identity_privacy_export_object_cancellation", migrations.TransactionModeDefault, privacyExportObjectCancellationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_privacy_export_object_cancellation_validate", migrations.TransactionModeDefault, privacyExportObjectCancellationValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), expand, validate), nil
}

// The object's identity.version domain already requires a positive integer,
// and its (export_id,worker_generation) primary key permits one row per value.
// Capping that value therefore bounds cancellation history without a row rewrite.
var privacyExportObjectCancellationSQL = fmt.Sprintf(`SET LOCAL lock_timeout = '2s';
ALTER TABLE identity.privacy_export_objects
 ADD CONSTRAINT identity_privacy_export_object_cancellation_bound CHECK(worker_generation<=%d) NOT VALID;`, privacyExportCancellationGenerationLimit)

const privacyExportObjectCancellationValidateSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE identity.privacy_export_objects VALIDATE CONSTRAINT identity_privacy_export_object_cancellation_bound;`
