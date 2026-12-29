package postgres

import (
	"context"
	"math"
	"reflect"
	"slices"

	"github.com/faustbrian/go-identity/delivery"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// EmailExportSubjectIndexMigrationSource adds the email history export's
// subject index: every retained, non-no-op intent by (deployment, tenant,
// subject, effect), whatever its purpose. The export selects generic enqueue
// and other purposes beyond identity_delivery_email_metadata_scope's partial
// purpose list, so without this index its subject read can scan the tenant.
// The step builds CONCURRENTLY and must run outside a transaction; check and
// drop an invalid build before retrying. The older partial index stays until
// a later contract step.
type EmailExportSubjectIndexMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s EmailExportSubjectIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Base == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, delivery.ErrInvalidInput
	}
	base := reflect.ValueOf(s.Base)
	if base.Kind() == reflect.Pointer && base.IsNil() {
		return nil, delivery.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	var intent, status bool
	var previous migrations.Version
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version {
			return nil, delivery.ErrInvalidInput
		}
		previous = step.Version()
		intent = intent || step.UpSQL() == intentSchemaSQL
		status = status || step.UpSQL() == stateSchemaSQL
	}
	if !intent || !status {
		return nil, delivery.ErrInvalidInput
	}
	next, err := migrations.NewMigration(s.Version, "identity_delivery_export_subject", migrations.TransactionModeNone, emailExportSubjectIndexSQL, "")
	if err != nil {
		return nil, delivery.ErrInvalidInput
	}
	return append(slices.Clone(history), next), nil
}

const emailExportSubjectIndexSQL = `CREATE INDEX CONCURRENTLY identity_delivery_export_subject
 ON identity.delivery_intents(deployment,tenant_id,subject_id,effect_id)
 WHERE NOT no_op;`
