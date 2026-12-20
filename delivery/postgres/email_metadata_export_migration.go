package postgres

import (
	"context"
	"math"
	"reflect"
	"slices"

	"github.com/faustbrian/go-identity/delivery"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// EmailMetadataExportIndexMigrationSource adds only a concurrent retained-email
// subject-prefix index after the authentic intent/attempt/status histories.
// It retains every terminal/erased row, adds no store/backfill/workflow and must
// run outside a transaction. Check/drop an invalid concurrent build before retry;
// a same-named invalid index is never accepted by the selected native reader.
type EmailMetadataExportIndexMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s EmailMetadataExportIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	var intent, attempt, status bool
	var previous migrations.Version
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version {
			return nil, delivery.ErrInvalidInput
		}
		previous = step.Version()
		intent = intent || step.UpSQL() == intentSchemaSQL
		attempt = attempt || step.UpSQL() == attemptSchemaSQL
		status = status || step.UpSQL() == stateSchemaSQL
	}
	if !intent || !attempt || !status {
		return nil, delivery.ErrInvalidInput
	}
	next, err := migrations.NewMigration(s.Version, "identity_delivery_email_metadata_scope", migrations.TransactionModeNone, emailMetadataExportIndexSQL, "")
	if err != nil {
		return nil, delivery.ErrInvalidInput
	}
	return append(slices.Clone(history), next), nil
}

const emailMetadataExportIndexSQL = `CREATE INDEX CONCURRENTLY identity_delivery_email_metadata_scope
 ON identity.delivery_intents(deployment,tenant_id,subject_id,effect_id)
 WHERE NOT no_op
 AND purpose IN ('identity.email.verification-request','identity.email.change-notification')
 AND command_purpose IN ('identity.password.signup','identity.username.signup','identity.email.verification-send','identity.email.change-request','identity.email.change-confirm');`
